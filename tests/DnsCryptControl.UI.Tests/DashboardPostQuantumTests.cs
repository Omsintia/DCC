using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Platform;
using DnsCryptControl.UI.Services;
using System.IO;
using System.Globalization;
using Xunit;

namespace DnsCryptControl.UI.Tests;

public sealed class DashboardPostQuantumTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 12, 12, 30, 0, TimeSpan.Zero);
    private sealed class Clock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class Config(string text) : IConfigFileService
    {
        public ConfigLoadResult Load() => ConfigLoadResult.Ok(text, "snapshot");
        public Task<ConfigSaveOutcome> SaveAndApplyAsync(string candidateText, string baseSha256, CancellationToken ct) => throw new NotSupportedException();
    }
    private sealed class Lists(ResolverListEntry[] entries) : IResolverListReader
    {
        public IReadOnlyList<ResolverListSnapshot> ReadAll() =>
            [new("public-resolvers", "", ResolverListState.Fresh, Now, new ResolverListParseResult(entries, [], null, false, false))];
    }
    private static ResolverListEntry Entry(string name, StampProtocol protocol = StampProtocol.DnsCrypt) =>
        new(name, name, "", ["stamp-" + name], [new(protocol, 7, "192.0.2.1", 443, null, null, [], null, null, [], false)], [], true, []);

    private static PostQuantumSummary Read(string toml, PostQuantumEvidenceStore facts, params ResolverListEntry[] entries) =>
        new DashboardPostQuantumReader(new Config(toml), new Lists(entries), facts).Read(true, null, Now);

    [Fact]
    public void CountsOnlyFreshEvidenceForTheCurrentStampAndKeepsUnresolvedPoolMembersUnknown()
    {
        const string pool = "server_names=['a','b']";
        var facts = new PostQuantumEvidenceStore(new Clock());
        var entries = new[] { Entry("a"), Entry("b") };
        facts.Record([new("A", PostQuantumState.UsesPostQuantum, "stamp-a", Now.AddMinutes(1)),
                      new("b", PostQuantumState.UsesPostQuantum, "old-stamp-b", Now.AddMinutes(1))]);
        var partial = Read(pool, facts, entries);
        Assert.Contains("1 of 2", partial.Text);
        Assert.DoesNotContain("all 2", partial.Text);
        Assert.True(partial.ShowResolverLink);
        facts.Record([new("b", PostQuantumState.UsesPostQuantum, "stamp-b", Now.AddSeconds(5))]);
        Assert.Contains("all 2", Read(pool, facts, entries).Text);
        Assert.Null(facts.Lookup("b", "stamp-b", Now.AddSeconds(5)));
        facts.Record([new("a", PostQuantumState.Unreachable)]);
        Assert.Null(facts.Lookup("a", "stamp-a", Now));
        Assert.Contains("0 of 2", Read(pool, facts, Entry("a")).Text);
    }

    [Fact]
    public void Single_checked_dnscrypt_server_describes_the_certificate_without_claiming_a_live_negotiation()
    {
        var facts = new PostQuantumEvidenceStore(new Clock());
        facts.Record([new("one", PostQuantumState.UsesPostQuantum, "stamp-one", Now.AddMinutes(1))]);
        var summary = Read("server_names=['one']", facts, Entry("one"));
        Assert.Equal("The one DNSCrypt server in the pool selects a post-quantum certificate.", summary.Text);
    }

    [Fact]
    public void Https_only_pool_explains_protocol_applicability_without_a_certificate_verdict()
    {
        var facts = new PostQuantumEvidenceStore(new Clock());
        var https = Entry("quad9", StampProtocol.DoH);
        var summary = Read("server_names=['quad9']", facts, https);
        Assert.Contains("DNS over HTTPS", summary.Text);
        Assert.Contains("does not apply", summary.Text);
        Assert.DoesNotContain("none of the eligible", summary.Text);

        // A disabled or unknown pin cannot establish the protocol of a live connection.
        Assert.Contains("no selected servers are eligible",
            Read("server_names=['quad9']\ndoh_servers=false", facts, https).Text);
        var unknown = Read("server_names=['quad9','missing']", facts, https).Text;
        Assert.DoesNotContain("does not apply to this pool", unknown);
        Assert.Contains("check", unknown, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Mixed_https_pool_counts_only_dnscrypt_members_in_certificate_results()
    {
        var facts = new PostQuantumEvidenceStore(new Clock());
        facts.Record([new("pq", PostQuantumState.UsesPostQuantum, "stamp-pq", Now.AddHours(1)),
                      new("old", PostQuantumState.ClassicOnly, "stamp-old", Now.AddHours(1))]);
        var summary = Read("server_names=['pq','old','web']", facts, Entry("pq"), Entry("old"), Entry("web", StampProtocol.DoH));
        Assert.Contains("1 of 2", summary.Text);
        Assert.Contains("DNS over HTTPS", summary.Text);
        Assert.DoesNotContain("1 of 3", summary.Text);
        Assert.DoesNotContain("others use a different key exchange", summary.Text);
    }

    [Fact]
    public void Automatic_mode_respects_disabled_dnscrypt_and_excluded_odoh_targets()
    {
        var facts = new PostQuantumEvidenceStore(new Clock());
        var entries = new[] { Entry("dns"), Entry("oblivious", StampProtocol.ODoHTarget) };
        var dnscryptOff = Read("dnscrypt_servers=false", facts, entries);
        Assert.Contains("DNSCrypt servers are disabled", dnscryptOff.Text);
        Assert.False(dnscryptOff.ShowResolverLink);
        var excluded = Read("odoh_servers=true\ndisabled_server_names=['oblivious']", facts, entries);
        Assert.Contains("automatic server choice", excluded.Text);
        Assert.DoesNotContain("includes Oblivious DoH", excluded.Text);
    }

    [Fact]
    public void Unknown_protocol_of_a_multi_source_name_is_not_an_all_odoh_pool()
    {
        var result = Read("server_names=['same']\nodoh_servers=true", new PostQuantumEvidenceStore(new Clock()),
            Entry("same"), Entry("same", StampProtocol.ODoHTarget));
        Assert.DoesNotContain("does not apply to this Oblivious DoH pool", result.Text);
        Assert.False(result.ShowResolverLink);
    }

    [Fact]
    public void PrivateRoutingOffAndAutomaticModesCannotPromoteAnOldDirectCheck()
    {
        var facts = new PostQuantumEvidenceStore(new Clock());
        facts.Record([new("a", PostQuantumState.UsesPostQuantum, "stamp-a", Now.AddDays(1))]);
        var entries = new[] { Entry("a"), Entry("b", StampProtocol.ODoHTarget) };
        foreach (var (toml, expected) in new[]
        {
            ("server_names=['a']\n[anonymized_dns]\nroutes=[{server_name='a',via=['relay'] }]", "relay routes"),
            ("server_names=['a','b']\nodoh_servers=true", "Oblivious DoH"),
            ("server_names=['a']\npqdnscrypt=false", "off in Configuration"),
            ("server_names=[]", "automatic server choice"),
            ("server_names=[]\n[anonymized_dns]\nroutes=[{server_name='*',via=['relay'] }]", "relay routes"),
            ("server_names=[]\nodoh_servers=true", "Oblivious DoH"),
            ("server_names=['a']\nproxy='socks5://localhost:1080'", "unavailable"),
        })
        {
            var result = Read(toml, facts, entries);
            Assert.Contains(expected, result.Text, StringComparison.OrdinalIgnoreCase);
            Assert.False(result.ShowResolverLink);
        }
    }

    [Fact]
    public void LiveLogCreditsOnlyAnEligibleDnsCryptNameAndDoesNotReadAnOldFileWhenSyslogIsSelected()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var time = Now.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            File.WriteAllText(Path.Combine(root.FullName, "dnscrypt-proxy.log"),
                $"[{time}] [NOTICE] [a] using the post-quantum X-Wing key exchange\n");
            const string toml = "server_names=['a']\nlog_file='dnscrypt-proxy.log'\n";
            string Summary(StampProtocol protocol, string extra = "") => new DashboardPostQuantumReader(
                new Config(toml + extra), new Lists([Entry("a", protocol)]), new PostQuantumEvidenceStore(new Clock()), root.FullName)
                .Read(true, Now.AddMinutes(-1), Now).Text;
            Assert.Contains("proxy log confirmed X-Wing for 1 of 1", Summary(StampProtocol.DnsCrypt));
            Assert.DoesNotContain("0 of 1", Summary(StampProtocol.DnsCrypt));
            Assert.DoesNotContain("confirmed", Summary(StampProtocol.DoH));
            Assert.DoesNotContain("confirmed", Summary(StampProtocol.DnsCrypt, "use_syslog=true"));
        }
        finally { root.Delete(recursive: true); }
    }

    [Fact]
    public void NoticesMustMatchTheCurrentRunFamilyAndFullMessage()
    {
        var noon = new DateTime(2026, 1, 12, 12, 0, 0, DateTimeKind.Local);
        var started = new DateTimeOffset(noon.AddMilliseconds(500));
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        const string suffix = " using the post-quantum X-Wing key exchange";
        string[] records = [
            "[2026-01-12 11:59:59] [NOTICE] [old]" + suffix,
            "[2026-01-12 12:00:00] [NOTICE] [uncertain]" + suffix,
            "[2026-01-12 12:00:00] [NOTICE] dnscrypt-proxy 2.1.20",
            "[2026-01-12 12:00:00] [NOTICE] [alpha]" + suffix,
            "[2026-01-12 12:00:02] [INFO] [wrong-level]" + suffix,
            "[2026-01-12 12:00:02] [NOTICE] [bad name]" + suffix,
            "[2026-01-12 12:00:02] [NOTICE] [quoted]" + suffix + " (example)",
            "[2026-01-12 12:00:03] [NOTICE] [beta]" + suffix,
            "[2026-01-12 13:00:01] [NOTICE] [future]" + suffix,
        ];
        foreach (var line in records)
            ProxyPostQuantumLog.Observe(line, started, started.AddMinutes(1), line.Contains("[alpha]", StringComparison.Ordinal), names);
        Assert.Equal(["alpha", "beta"], names.OrderBy(x => x, StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public void Current_2121_startup_banner_discards_2120_negotiations_in_the_same_log()
    {
        var started = new DateTimeOffset(new DateTime(2026, 1, 12, 12, 0, 0, DateTimeKind.Local));
        var now = started.AddSeconds(5);
        var names = new HashSet<string>();
        const string prefix = "[2026-01-12 12:00:00] [NOTICE] ";
        const string negotiated = "] using the post-quantum X-Wing key exchange";
        ProxyPostQuantumLog.Observe(prefix + "dnscrypt-proxy 2.1.20", started, now, true, names);
        ProxyPostQuantumLog.Observe(prefix + "[previous" + negotiated, started, now, true, names);
        ProxyPostQuantumLog.Observe(prefix + "dnscrypt-proxy 2.1.21", started, now, true, names);
        Assert.Empty(names);
        ProxyPostQuantumLog.Observe(prefix + "[current" + negotiated, started, now, true, names);
        Assert.Equal("current", Assert.Single(names));
    }

    [Fact]
    public void ReusedOperationalLogRequiresPostStartBytesForStartupSecondAndACompleteRecord()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(root.FullName, "dnscrypt-proxy.log");
            var started = new DateTimeOffset(new DateTime(2026, 1, 12, 12, 0, 0, DateTimeKind.Local)).AddMilliseconds(250);
            var timestamp = started.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            string Line(string name) => $"[{timestamp}] [NOTICE] [{name}] using the post-quantum X-Wing key exchange";
            // Older bytes can carry a later wall-clock timestamp after a clock correction.
            File.WriteAllText(path, Line("previous") + "\n" + Line("previous-ahead").Replace("12:00:00", "12:00:01") + "\n");
            File.SetCreationTimeUtc(path, started.UtcDateTime.AddDays(-1));
            ProxyLogStart anchor;
            using (var stream = File.OpenRead(path))
            {
                var file = WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
                anchor = new(started, file.Volume, file.Index, stream.Length);
            }
            File.AppendAllText(path, Line("current") + "\n" + Line("partial"));
            var log = new ProxyPostQuantumLog(root.FullName);
            var names = log.Read(path, started, started.AddMinutes(1), anchor);
            Assert.Equal("current", Assert.Single(names));
            File.AppendAllText(path, "\n");
            Assert.Contains("partial", log.Read(path, started, started.AddMinutes(1), anchor));
            var other = Path.Combine(root.FullName, "blocked-names.txt");
            File.Copy(path, other);
            Assert.Empty(log.Read(other, started, started.AddMinutes(1), anchor));
            Assert.Empty(log.Read(path, started.AddMinutes(1), started.AddMinutes(2), anchor));
        }
        finally { root.Delete(recursive: true); }
    }
}
