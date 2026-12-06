using System.Text;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.PostQuantum;

namespace DnsCryptControl.Service.Tests;

public sealed class PostQuantumCheckerTests
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static ResolverListEntry Entry(string name, string endpoint = "9.9.9.9:443", string provider = "resolver", byte key = 1)
    {
        var address = Encoding.ASCII.GetBytes(endpoint);
        var hostname = Encoding.ASCII.GetBytes("2.dnscrypt-cert." + provider + ".example");
        byte[] stamp = [1, 7, 0, 0, 0, 0, 0, 0, 0, (byte)address.Length, ..address, 32,
            ..Enumerable.Repeat(key, 32), (byte)hostname.Length, ..hostname];
        var encoded = "sdns://" + Convert.ToBase64String(stamp).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return Assert.Single(ResolverListParser.Parse($"## {name}\nResolver\n{encoded}\n", "").Entries);
    }

    private static PostQuantumCatalogLease Policy(string config, bool armed, params ResolverListEntry[] entries) =>
        new(new PostQuantumProbePolicy(TomlConfigDocument.Parse(config), entries), armed);

    [Theory]
    [InlineData("pqdnscrypt = false", PostQuantumState.Disabled)]
    [InlineData("dnscrypt_servers = false", PostQuantumState.Disabled)]
    [InlineData("ipv4_servers = false\nipv6_servers = true", PostQuantumState.Disabled)]
    [InlineData("disabled_server_names = ['SERVER']", PostQuantumState.Disabled)]
    [InlineData("cert_ignore_timestamp = true", PostQuantumState.NotChecked)]
    [InlineData("offline_mode = true", PostQuantumState.Disabled)]
    [InlineData("proxy = 'socks5://127.0.0.1:9050'", PostQuantumState.NotChecked)]
    [InlineData("[anonymized_dns]\nroutes = [{server_name='*', via=['relay']}]", PostQuantumState.BehindRelay)]
    public void Egress_restrictions_are_applied_before_cached_or_live_evidence(string config, PostQuantumState expected)
    {
        var clock = new Clock();
        var row = Entry("server");
        string live = "";
        int calls = 0;
        var checker = new PostQuantumChecker(() => Policy(live, false, row), (_, _) =>
        {
            calls++;
            return Task.FromResult(new CertificateProbeResult(PostQuantumState.UsesPostQuantum, clock.Now.AddDays(4)));
        }, clock);
        Assert.Equal(PostQuantumState.UsesPostQuantum, Assert.Single(checker.Check(["server"]).Value!).State);
        live = config;
        Assert.Equal(expected, Assert.Single(checker.Check(["server"]).Value!).State);
        Assert.Equal(1, calls);
    }

    [Theory]
    [InlineData("9.9.9.9:8443", "other", 2)]
    [InlineData("1.1.1.1:443", "resolver", 2)]
    [InlineData("1.1.1.1:443", "other", 1)]
    public void Routing_an_alias_suppresses_other_names_sharing_its_address_provider_or_key(string ip, string provider, byte key)
    {
        var routed = Entry("routed", ip, provider, key);
        var direct = Entry("server");
        var clock = new Clock();
        var checker = new PostQuantumChecker(
            () => Policy("[anonymized_dns]\nroutes=[{server_name='routed',via=['*']}]", false, routed, direct),
            (_, _) => throw new InvalidOperationException("A routed alias was contacted"), clock);
        Assert.Equal(PostQuantumState.BehindRelay, Assert.Single(checker.Check(["server"]).Value!).State);
    }

    [Theory]
    [InlineData(53)]
    [InlineData(853)]
    public void Armed_switch_refuses_standard_dns_ports(int port)
    {
        var checker = new PostQuantumChecker(() => Policy("", true, Entry("server", "9.9.9.9:" + port)),
            (_, _) => throw new InvalidOperationException("Blocked port was contacted"), new Clock());
        Assert.Equal(PostQuantumState.BlockedByKillSwitch, Assert.Single(checker.Check(["server"]).Value!).State);
    }

    [Fact]
    public void Cache_is_bound_to_the_stamp_and_expires_at_earliest_signed_boundary_or_24_hours()
    {
        var clock = new Clock();
        int calls = 0;
        var row = Entry("server");
        var checker = new PostQuantumChecker(() => Policy("", false, row), (_, _) =>
        {
            calls++;
            return Task.FromResult(new CertificateProbeResult(PostQuantumState.ClassicOnly,
                clock.Now + (calls == 1 ? TimeSpan.FromMinutes(2) : TimeSpan.FromDays(5))));
        }, clock);
        PostQuantumServerResult Check() => Assert.Single(checker.Check(["server"]).Value!);
        Assert.Equal(clock.Now.AddMinutes(2), Check().ValidUntilUtc);
        clock.Now = clock.Now.AddMinutes(1);
        Assert.Equal(row.StampStrings[0], Check().Stamp);
        Assert.Equal(1, calls);
        clock.Now = clock.Now.AddMinutes(1);
        Assert.Equal(clock.Now.AddDays(1), Check().ValidUntilUtc);
        row = Entry("server", "1.1.1.1:443", "next", 2);
        Assert.Equal(row.StampStrings[0], Check().Stamp);
        Assert.Equal(3, calls);
    }

    [Fact]
    public void Rejects_addresses_stamps_duplicates_and_over_budget_requests_before_loading_or_probing()
    {
        var checker = new PostQuantumChecker(() => throw new InvalidOperationException("Policy was opened"),
            (_, _) => throw new InvalidOperationException("A resolver was contacted"), new Clock());
        foreach (var invalid in new[] { new[] { "9.9.9.9" }, ["host:443"], ["sdns://AAA"], ["one", "ONE"],
            Enumerable.Range(0, 41).Select(n => $"r{n}").ToArray() })
            Assert.Equal(PlatformErrorKind.InvalidArgument, checker.Check(invalid).Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Missing_local_policy_input_reports_not_found_before_any_transport_call(bool missingDirectory)
    {
        const string privateDetail = "private fixture path";
        int contacts = 0;
        PostQuantumCatalogLease Missing() => throw (missingDirectory
            ? (IOException)new DirectoryNotFoundException(privateDetail)
            : new FileNotFoundException(privateDetail));
        var checker = new PostQuantumChecker(Missing, (_, _) =>
        {
            contacts++;
            return Task.FromResult(new CertificateProbeResult(PostQuantumState.Unreachable));
        }, new Clock());
        var result = checker.Check(["server"]);
        Assert.Equal(PlatformErrorKind.NotFound, result.Error);
        Assert.Contains(".minisig", result.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(privateDetail, result.Message, StringComparison.Ordinal);
        Assert.Equal(0, contacts);
    }

    [Theory]
    [InlineData("[pqdnscrypt]\nunexpected=true")]
    [InlineData("[proxy]\nunexpected='path'")]
    [InlineData("anonymized_dns='bad'")]
    [InlineData("[anonymized_dns]\nroutes=[{server_name='server',via=[1]}]")]
    public void Invalid_routing_or_privacy_field_shapes_never_authorize_a_probe(string config)
    {
        int calls = 0;
        var checker = new PostQuantumChecker(() => Policy(config, false, Entry("server")),
            (_, _) => { calls++; return Task.FromResult(new CertificateProbeResult(PostQuantumState.Unreachable)); }, new Clock());
        Assert.False(checker.Check(["server"]).Success);
        Assert.Equal(0, calls);
    }

    [Fact]
    public void Only_named_unambiguous_signed_DNSCrypt_rows_can_authorize_connection()
    {
        var one = Entry("one");
        var second = Entry("two", "1.1.1.1:443", "other", 2);
        var multi = one with { Name = "multi", Stamps = [one.Stamps[0], second.Stamps[0]], StampStrings = [one.StampStrings[0], second.StampStrings[0]] };
        var shadowed = one with { Name = "shadowed" };
        var statics = $"[static.shadowed]\nstamp='{second.StampStrings[0]}'\n[static.private]\nstamp='{one.StampStrings[0]}'";
        var checker = new PostQuantumChecker(() => Policy(statics, false, one, one, multi, shadowed),
            (_, _) => throw new InvalidOperationException("Untrusted or ambiguous row was contacted"), new Clock());
        var batch = checker.Check(["one", "multi", "shadowed", "private", "missing"]);
        Assert.True(batch.Success);
        Assert.All(batch.Value!, row => Assert.Equal(PostQuantumState.NotChecked, row.State));
    }

    [Fact]
    public void A_changed_route_stops_following_waves_and_invalidates_already_completed_evidence()
    {
        var rows = Enumerable.Range(0, 15).Select(i => Entry($"node{i}", "9.9.9.9:" + (1000 + i))).ToArray();
        int opens = 0, contacts = 0;
        var clock = new Clock();
        var checker = new PostQuantumChecker(() => Policy(++opens == 1 ? "" :
            "[anonymized_dns]\nroutes=[{server_name='*',via=['relay']}]", false, rows), (_, _) =>
            { contacts++; return Task.FromResult(new CertificateProbeResult(PostQuantumState.UsesPostQuantum, clock.Now.AddHours(1))); }, clock);
        var batch = checker.Check(rows.Select(r => r.Name).ToArray());
        Assert.All(batch.Value!, row => Assert.Equal(PostQuantumState.BehindRelay, row.State));
        Assert.InRange(contacts, 1, 8);
    }

    [Fact]
    public void A_static_routed_stamp_suppresses_its_signed_alias_without_becoming_a_probe_source()
    {
        var signed = Entry("server");
        string policy = $"[static.private]\nstamp='{signed.StampStrings[0]}'\n[anonymized_dns]\nroutes=[{{server_name='private',via=['relay']}}]";
        var checker = new PostQuantumChecker(() => Policy(policy, false, signed),
            (_, _) => throw new InvalidOperationException("Routed static alias was contacted"), new Clock());
        Assert.Equal(PostQuantumState.BehindRelay, Assert.Single(checker.Check(["server"]).Value!).State);
    }

    [Fact]
    public void A_second_name_for_a_routed_providers_other_endpoint_is_also_private()
    {
        var routed = Entry("routed", "9.9.9.9:443", "same-provider", 1);
        var alias = Entry("alias", "1.1.1.1:443", "same-provider", 2);
        var shared = Entry("shared", "1.1.1.1:8443", "other-provider", 3);
        var checker = new PostQuantumChecker(() => Policy("[anonymized_dns]\nroutes=[{server_name='routed',via=['relay']}]",
            false, routed, alias, shared), (_, _) => throw new InvalidOperationException("A routed endpoint was contacted"), new Clock());
        Assert.Equal(PostQuantumState.BehindRelay, Assert.Single(checker.Check(["shared"]).Value!).State);
    }

    [Fact]
    public void Oblivious_pool_targets_do_not_claim_PQ_and_discovery_does_not_contact_a_direct_alternative()
    {
        using var stream = typeof(ProtectedPaths).Assembly.GetManifestResourceStream("odoh-servers.md")!;
        using var reader = new StreamReader(stream);
        var target = ResolverListParser.Parse(reader.ReadToEnd(), "").Entries.First(r => r.Stamps.Count == 1 && r.PrimaryProtocol == StampProtocol.ODoHTarget);
        var checker = new PostQuantumChecker(() => Policy($"odoh_servers=true\nserver_names=['{target.Name}']", false, target, Entry("server")),
            (_, _) => throw new InvalidOperationException("An oblivious pool initiated a direct connection"), new Clock());
        var batch = checker.Check([target.Name, "server"]).Value!;
        Assert.Equal(PostQuantumState.NotApplicable, batch[0].State);
        Assert.Equal(PostQuantumState.NotChecked, batch[1].State);
    }

    [Fact]
    public void Forty_request_batch_limits_simultaneous_connections_and_never_retries_a_failed_stamp()
    {
        var rows = Enumerable.Range(0, 40).Select(i => Entry($"node{i}", "9.9.9.9:" + (1000 + i))).ToArray();
        int calls = 0, concurrent = 0, maximum = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<CertificateProbeResult> Check(ServerStamp _, CancellationToken token)
        {
            maximum = Math.Max(maximum, Interlocked.Increment(ref concurrent));
            var wave = release;
            if (++calls % 8 == 0)
            {
                release = new(TaskCreationOptions.RunContinuationsAsynchronously);
                wave.SetResult();
            }
            try { await wave.Task.WaitAsync(token); return new(PostQuantumState.Unreachable); }
            finally { Interlocked.Decrement(ref concurrent); }
        }
        var helper = new PostQuantumChecker(() => Policy("", false, rows), Check, new Clock());
        var batch = helper.Check(rows.Select(r => r.Name).ToArray());
        Assert.Equal(40, calls);
        Assert.Equal(8, maximum);
        Assert.All(batch.Value!, row => Assert.Equal(PostQuantumState.Unreachable, row.State));
    }

    [Fact]
    public async Task A_stalled_transport_cannot_hold_the_API_or_allow_an_overlapping_second_batch()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var stalled = new TaskCompletionSource<CertificateProbeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var policy = new PostQuantumProbePolicy(TomlConfigDocument.Parse(""), [Entry("server")]);
        var checker = new PostQuantumChecker(() => new PostQuantumCatalogLease(policy, false),
            (_, _) => { entered.SetResult(); return stalled.Task; }, new Clock(), TimeSpan.FromMilliseconds(650));
        // The synchronous caller must leave a pool thread available for the checker to start its probe.
        var running = Task.Factory.StartNew(() => checker.Check(["server"]),
            CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(PlatformErrorKind.Timeout, (await running.WaitAsync(TimeSpan.FromSeconds(3))).Error);
            Assert.Equal(PlatformErrorKind.Conflict, checker.Check(["server"]).Error);
        }
        finally { stalled.TrySetResult(new CertificateProbeResult(PostQuantumState.Unreachable)); }
    }
}
