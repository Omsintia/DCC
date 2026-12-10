using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Linq;
using System.Runtime.Versioning;
using DnsCryptControl.Platform;
using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Dispatch.Handlers;
using DnsCryptControl.Ipc.Serialization;
using Microsoft.Extensions.Logging.Abstractions;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;
using DnsCryptControl.Service.Tests.Fakes;
using Microsoft.Win32;
using Xunit;

namespace DnsCryptControl.Service.Tests;

[SupportedOSPlatform("windows10.0.19041")]
public class WindowsDnsAdapterConfiguratorTests
{
    // ---- fakes for the two OS seams ----

    private sealed class FakeQuery : INetworkInterfaceQuery
    {
        public List<AdapterInfo> Adapters { get; } = new();
        public Dictionary<Guid, IReadOnlyList<string>> RetiredOverrides { get; } = new();
        public IReadOnlyList<AdapterInfo> GetAdapters() => Adapters;
        public IReadOnlyList<string>? ReadExistingDns(Guid id) => RetiredOverrides.GetValueOrDefault(id);
    }

    private sealed record SetCall(Guid Guid, string? Server, bool Ipv6, bool Cleared);

    private sealed class FakeSetter(FakeQuery query) : IInterfaceDnsSetter
    {
        public List<SetCall> Calls { get; } = new();
        public uint FailWith { get; set; }

        public uint SetNameServer(Guid interfaceGuid, string serverList, bool ipv6)
        {
            Calls.Add(new SetCall(interfaceGuid, serverList, ipv6, Cleared: false));
            return Update(interfaceGuid, serverList, ipv6);
        }

        public uint ClearToDhcp(Guid interfaceGuid, bool ipv6)
        {
            Calls.Add(new SetCall(interfaceGuid, null, ipv6, Cleared: true));
            return Update(interfaceGuid, "", ipv6);
        }

        private uint Update(Guid guid, string list, bool ipv6)
        {
            if (FailWith != 0) return FailWith;
            var i = query.Adapters.FindIndex(a => a.Guid == guid);
            if (i >= 0)
            {
                var adapter = query.Adapters[i];
                var next = adapter.ReadConfiguredServers().Where(s => s.Contains(':') != ipv6)
                    .Concat(list.Split(',', StringSplitOptions.RemoveEmptyEntries)).ToArray();
                query.Adapters[i] = adapter with { ReadConfiguredServers = () => next };
            }
            return 0;
        }
    }

    [Fact]
    public void Seams_areImplementable_andExposeExpectedShapes()
    {
        var guid = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(new AdapterInfo(
            guid,
            "Ethernet0",
            System.Net.NetworkInformation.NetworkInterfaceType.Ethernet,
            () => new[] { "1.1.1.1" }));

        INetworkInterfaceQuery q = query;
        Assert.Single(q.GetAdapters());

        IInterfaceDnsSetter s = new FakeSetter(query);
        Assert.Equal(0u, s.SetNameServer(guid, "127.0.0.1", ipv6: false));
        Assert.Equal(0u, s.ClearToDhcp(guid, ipv6: true));
    }

    // ---- Cycle 2: Apply helpers ----

    private static DnsBackupStore TempStore(out string path)
    {
        path = System.IO.Path.Combine(System.IO.Directory.CreateTempSubdirectory("dcc-adapter-").FullName, "backup.json");
        return new DnsBackupStore(path);
    }

    private static void RemoveTempStore(string path)
    {
        System.IO.File.Delete(path);
        System.IO.Directory.Delete(System.IO.Path.GetDirectoryName(path)!);
    }

    private static AdapterInfo Eth(Guid g, params string[] dns) =>
        new(g, "Ethernet0", System.Net.NetworkInformation.NetworkInterfaceType.Ethernet, () => dns);

    [Fact]
    public void Apply_setsLoopbackV4andV6_onEachEligibleAdapter_andSkipsLoopback()
    {
        var eth = Guid.NewGuid();
        var loop = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        query.Adapters.Add(new AdapterInfo(loop, "Loopback Pseudo-Interface 1",
            System.Net.NetworkInformation.NetworkInterfaceType.Loopback, () => new[] { "127.0.0.1" }));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);

            var result = cfg.ApplyLoopbackToAllAdapters();

            Assert.True(result.Success);
            // Loopback adapter must NOT be touched.
            Assert.DoesNotContain(setter.Calls, c => c.Guid == loop);
            // Eth gets v4 127.0.0.1 and v6 ::1.
            Assert.Contains(setter.Calls, c => c.Guid == eth && !c.Ipv6 && c.Server == "127.0.0.1");
            Assert.Contains(setter.Calls, c => c.Guid == eth && c.Ipv6 && c.Server == "::1");
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Apply_pins_only_bound_families_and_does_not_back_up_an_unbound_interface()
    {
        var v4 = Eth(Guid.NewGuid(), "192.0.2.1") with { Bindings = IpBindings.IPv4 };
        var v6 = Eth(Guid.NewGuid(), "2001:db8::1") with { Bindings = IpBindings.IPv6, Type = NetworkInterfaceType.Tunnel };
        var filter = Eth(Guid.NewGuid()) with { Bindings = IpBindings.None };
        var query = new FakeQuery();
        query.Adapters.AddRange([v4, v6, filter]);
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var configurator = new WindowsDnsAdapterConfigurator(query, setter, store);

            Assert.True(configurator.ApplyLoopbackToAllAdapters().Success);

            Assert.Equal(new[] { new SetCall(v4.Guid, "127.0.0.1", false, false), new SetCall(v6.Guid, "::1", true, false) }, setter.Calls);
            Assert.Equal(2, store.Load()!.Interfaces.Count);
            Assert.True(configurator.RestoreDns().Success);
            Assert.False(store.Exists);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Apply_capturesPriorDns_intoBackup_andMarksLoopbackApplied()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8", "8.8.4.4"));
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, new FakeSetter(query), store);

            cfg.ApplyLoopbackToAllAdapters();

            var state = store.Load();
            Assert.NotNull(state);
            var slice = Assert.Single(state!.Interfaces);
            Assert.Equal("{" + eth.ToString().ToUpperInvariant() + "}", slice.InterfaceGuid.ToUpperInvariant());
            Assert.True(slice.WasIpv4Static);                 // had explicit servers
            Assert.Equal(new[] { "8.8.8.8", "8.8.4.4" }, slice.Ipv4Servers);
            Assert.False(slice.WasIpv6Static);                // no IPv6 servers on this adapter
            Assert.Null(slice.Ipv6Servers);
            Assert.True(cfg.IsLoopbackApplied());
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Apply_isIdempotent_doesNotOverwriteAnUnrestoredBackup()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));         // first apply records 8.8.8.8
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, new FakeSetter(query), store);
            cfg.ApplyLoopbackToAllAdapters();

            // Simulate the world AFTER lockdown: live DNS now reads loopback. A second Apply must
            // NOT overwrite the pristine 8.8.8.8 capture with 127.0.0.1.
            query.Adapters.Clear();
            query.Adapters.Add(Eth(eth, "127.0.0.1"));
            cfg.ApplyLoopbackToAllAdapters();

            var slice = Assert.Single(store.Load()!.Interfaces);
            Assert.Equal(new[] { "8.8.8.8" }, slice.Ipv4Servers);   // original preserved
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Apply_recordsDhcp_whenAdapterHadNoStaticServers()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth));     // no DNS servers => was DHCP/automatic
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, new FakeSetter(query), store);
            cfg.ApplyLoopbackToAllAdapters();

            var slice = Assert.Single(store.Load()!.Interfaces);
            Assert.False(slice.WasIpv4Static);
            Assert.Null(slice.Ipv4Servers);
        }
        finally { RemoveTempStore(path); }
    }

    // IC-5 dual-stack test: mixed IPv4+IPv6 DnsAddresses must be split by address family.
    [Fact]
    public void Apply_splitsDnsAddressesByFamily_dualStackAdapter()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        // DnsAddresses returns IPv4 and IPv6 intermixed — must be partitioned by family.
        query.Adapters.Add(Eth(eth, "8.8.8.8", "2001:4860:4860::8888"));
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, new FakeSetter(query), store);
            cfg.ApplyLoopbackToAllAdapters();

            var state = store.Load();
            Assert.NotNull(state);
            var slice = Assert.Single(state!.Interfaces);

            // IPv4 family only.
            Assert.True(slice.WasIpv4Static);
            Assert.Equal(new[] { "8.8.8.8" }, slice.Ipv4Servers);

            // IPv6 family only.
            Assert.True(slice.WasIpv6Static);
            Assert.Equal(new[] { "2001:4860:4860::8888" }, slice.Ipv6Servers);
        }
        finally { RemoveTempStore(path); }
    }

    // ---- Cycle 3: Restore + Reassert + error mapping ----

    [Fact]
    public void Restore_replaysStaticServers_thenClearsTheInterfaceSlice()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8", "8.8.4.4"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();
            setter.Calls.Clear();

            var restore = cfg.RestoreDns();

            Assert.True(restore.Success);
            // v4 re-applied as the captured static list.
            Assert.Contains(setter.Calls, c => c.Guid == eth && !c.Ipv6 && !c.Cleared && c.Server == "8.8.8.8,8.8.4.4");
            // v6 had no separate static capture in this fake => reverted to DHCP.
            Assert.Contains(setter.Calls, c => c.Guid == eth && c.Ipv6 && c.Cleared);
            // Slice cleared after a successful restore. Interfaces was the only captured slice, so
            // clearing it routes through SaveOrDeleteIfEmpty and removes the backup file (zero residue).
            Assert.False(cfg.IsLoopbackApplied());
            Assert.False(store.Exists);
            Assert.Null(store.Load());
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_revertsToDhcp_whenAdapterWasNotStatic()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth));     // was DHCP
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();
            setter.Calls.Clear();

            cfg.RestoreDns();

            Assert.Contains(setter.Calls, c => c.Guid == eth && !c.Ipv6 && c.Cleared);
            Assert.Contains(setter.Calls, c => c.Guid == eth && c.Ipv6 && c.Cleared);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_onEmptyBackup_isNoOpSuccess()
    {
        var store = TempStore(out var path);
        try
        {
            var query = new FakeQuery();
            var cfg = new WindowsDnsAdapterConfigurator(query, new FakeSetter(query), store);
            Assert.True(cfg.RestoreDns().Success);   // nothing recorded
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Apply_mapsSetterFailure_toOperationFailed()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        var setter = new FakeSetter(query) { FailWith = 5 };   // ERROR_ACCESS_DENIED
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            var result = cfg.ApplyLoopbackToAllAdapters();
            Assert.False(result.Success);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
            Assert.Contains("Win32 error 5", result.Message);
        }
        finally { RemoveTempStore(path); }
    }

    // IC-7: Loopback addresses must be stripped from the backup capture so RestoreDns
    // never re-pins loopback instead of real DNS or DHCP.
    [Fact]
    public void Apply_excludesLoopbackFromCapturedBackup()
    {
        var eth1 = Guid.NewGuid();
        var eth2 = Guid.NewGuid();
        var query = new FakeQuery();
        // Adapter with loopback-only DNS: must be treated as DHCP (WasIpv4Static=false, Ipv4Servers=null).
        query.Adapters.Add(Eth(eth1, "127.0.0.1"));
        // Adapter with a mix of loopback + real DNS: loopback stripped, real server kept.
        query.Adapters.Add(Eth(eth2, "127.0.0.1", "8.8.8.8"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();

            var state = store.Load();
            Assert.NotNull(state);
            Assert.Equal(2, state!.Interfaces.Count);

            var slice1 = state.Interfaces.Single(s => s.InterfaceGuid.Contains(eth1.ToString(), StringComparison.OrdinalIgnoreCase));
            // Loopback-only: must look like DHCP to RestoreDns.
            Assert.False(slice1.WasIpv4Static);
            Assert.Null(slice1.Ipv4Servers);

            var slice2 = state.Interfaces.Single(s => s.InterfaceGuid.Contains(eth2.ToString(), StringComparison.OrdinalIgnoreCase));
            // Mixed: loopback dropped, real server retained.
            Assert.True(slice2.WasIpv4Static);
            Assert.Equal(new[] { "8.8.8.8" }, slice2.Ipv4Servers);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_onLoopbackOnlyCapturedAdapter_callsClearToDhcp()
    {
        // Simulate a backup that was written when the adapter already had loopback DNS
        // (i.e. loopback was excluded → WasIpv4Static=false). RestoreDns must call ClearToDhcp,
        // not SetNameServer, for that family.
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "127.0.0.1"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();
            setter.Calls.Clear();

            var restore = cfg.RestoreDns();

            Assert.True(restore.Success);
            // v4: loopback-only capture → must clear to DHCP, never re-set loopback.
            Assert.Contains(setter.Calls, c => c.Guid == eth && !c.Ipv6 && c.Cleared);
            Assert.DoesNotContain(setter.Calls, c => c.Guid == eth && !c.Ipv6 && !c.Cleared && c.Server == "127.0.0.1");
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_mapsSetterFailure_toOperationFailed()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();
            // Now make the setter fail so RestoreDns hits an error.
            setter.FailWith = 5;   // ERROR_ACCESS_DENIED
            setter.Calls.Clear();

            var result = cfg.RestoreDns();

            Assert.False(result.Success);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
            Assert.Contains("Win32 error 5", result.Message);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Configured_reads_exclude_lease_servers_and_preserve_static_order_per_family()
    {
        var id = Guid.NewGuid();
        var v4 = $@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{id:B}";
        var v6 = $@"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{id:B}";
        var registry = new InMemoryRegistryRoot()
            .WithValue(v4, "DhcpNameServer", "192.0.2.99", RegistryValueKind.String)
            .WithValue(v6, "NameServer", "2001:db8::b,2001:db8::a", RegistryValueKind.String);
        var query = new FakeQuery();
        query.Adapters.Add(new(id, "Ethernet", NetworkInterfaceType.Ethernet,
            () => SystemNetworkInterfaceQuery.ReadConfiguredServers(registry, id)));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            var slice = Assert.Single(store.Load()!.Interfaces);
            Assert.False(slice.WasIpv4Static);
            Assert.Null(slice.Ipv4Servers);
            Assert.Equal(new[] { "2001:db8::b", "2001:db8::a" }, slice.Ipv6Servers);
            Assert.True(cfg.RestoreDns().Success);
            Assert.Contains(setter.Calls, c => c.Guid == id && !c.Ipv6 && c.Cleared);
            Assert.Contains(setter.Calls, c => c.Guid == id && c.Ipv6 && c.Server == "2001:db8::b,2001:db8::a");
        }
        finally { RemoveTempStore(path); }
    }

    [Theory]
    [InlineData("2001:db8::1", RegistryValueKind.String)]
    [InlineData("not an address", RegistryValueKind.String)]
    [InlineData(42, RegistryValueKind.DWord)]
    public void Invalid_static_override_prevents_every_pin(object invalid, RegistryValueKind kind)
    {
        var id = Guid.NewGuid();
        var reg = new InMemoryRegistryRoot().WithValue(
            $@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{id:B}", "NameServer", invalid, kind);
        var query = new FakeQuery();
        query.Adapters.Add(Eth(Guid.NewGuid()));
        query.Adapters.Add(new(id, "second", NetworkInterfaceType.Ethernet, () => SystemNetworkInterfaceQuery.ReadConfiguredServers(reg, id)));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.False(cfg.ApplyLoopbackToAllAdapters().Success);
            Assert.Empty(setter.Calls);
            Assert.False(store.Exists);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_preserves_a_later_change_and_keeps_the_unfinished_capture()
    {
        var id = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(id, "192.0.2.1"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            query.Adapters[0] = Eth(id, "192.0.2.99", "::1");
            setter.Calls.Clear();
            Assert.Equal(PlatformErrorKind.Conflict, cfg.RestoreDns().Error);
            Assert.DoesNotContain(setter.Calls, c => !c.Ipv6);
            Assert.Equal(new[] { "192.0.2.1" }, Assert.Single(store.Load()!.Interfaces).Ipv4Servers);
            setter.Calls.Clear();
            Assert.Equal(PlatformErrorKind.Conflict, cfg.ApplyLoopbackToAllAdapters().Error);
            var restarted = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.Equal(PlatformErrorKind.Conflict, restarted.ApplyLoopbackToAllAdapters().Error);
            Assert.Empty(setter.Calls);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Restore_retains_a_missing_adapter_and_releases_the_rest_before_retry()
    {
        var query = new FakeQuery();
        var first = Guid.NewGuid();
        var missing = Guid.NewGuid();
        query.Adapters.Add(Eth(first, "192.0.2.10"));
        query.Adapters.Add(Eth(missing, "192.0.2.21"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            var removed = query.Adapters[1];
            query.Adapters.RemoveAt(1);
            Assert.Equal(PlatformErrorKind.NotFound, cfg.RestoreDns().Error);
            Assert.Equal(missing, Guid.Parse(Assert.Single(store.Load()!.Interfaces).InterfaceGuid));
            query.Adapters.Add(removed);
            setter.Calls.Clear();
            Assert.True(cfg.RestoreDns().Success);
            Assert.DoesNotContain(setter.Calls, x => x.Guid == first);
            Assert.False(store.Exists);
        }
        finally { RemoveTempStore(path); }
    }

    [Theory]
    [InlineData("192.0.2.21", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("192.0.2.99", false)]
    [InlineData(null, false)]
    public void Restore_checks_saved_values_before_retiring_an_unavailable_adapter(string? current, bool recovered)
    {
        var id = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(id, "192.0.2.21"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var configurator = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(configurator.ApplyLoopbackToAllAdapters().Success);
            query.Adapters.Clear();
            if (current is not null)
                query.RetiredOverrides.Add(id, new[] { current });
            setter.Calls.Clear();

            Assert.Equal(recovered, configurator.RestoreDns().Success);
            Assert.Equal(!recovered, store.Exists);
            Assert.Empty(setter.Calls);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Access_denied_reading_a_new_adapter_leaves_prior_captures_and_dns_untouched()
    {
        var id = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(id, "192.0.2.1"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            var before = System.IO.File.ReadAllBytes(path);
            query.Adapters.Add(new(Guid.NewGuid(), "new", NetworkInterfaceType.Ethernet,
                () => throw new UnauthorizedAccessException()));
            setter.Calls.Clear();
            Assert.False(cfg.ReassertLoopback().Success);
            Assert.Empty(setter.Calls);
            Assert.Equal(before, System.IO.File.ReadAllBytes(path));
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Failed_final_backup_deletion_reports_failure_and_restore_can_retry()
    {
        var query = new FakeQuery();
        query.Adapters.Add(Eth(Guid.NewGuid(), "192.0.2.4"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            var before = System.IO.File.ReadAllBytes(path);
            using (System.IO.File.Open(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.Read))
            {
                Assert.False(cfg.RestoreDns().Success);
                Assert.Equal(before, System.IO.File.ReadAllBytes(path));
            }
            setter.Calls.Clear();
            Assert.True(cfg.RestoreDns().Success);
            Assert.Empty(setter.Calls);
            Assert.False(store.Exists);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Standalone_restore_failure_leaves_intent_on_and_watcher_can_enforce_until_retry()
    {
        var query = new FakeQuery();
        query.Adapters.Add(Eth(Guid.NewGuid(), "192.0.2.1"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        var intentPath = System.IO.Path.ChangeExtension(path, ".intent");
        try
        {
            var intent = new ProtectionStateStore(intentPath);
            var writer = new ProtectionStateWriter(intent);
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(writer.EnableProtection().Success);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            var restore = new RestoreDnsHandler(cfg, writer);
            var request = new IpcRequest(IpcCommandType.RestoreDns, null);
            setter.FailWith = 5;
            Assert.False(IpcSerializer.DeserializePayload<Result>(restore.Handle(request))!.Success);
            Assert.True(intent.Load().ProtectionEnabled);
            using var watcher = new NetworkChangeWatcher(cfg, intent, NullLogger<NetworkChangeWatcher>.Instance,
                SystemDebounceTimer.Create, registerNativeWatches: false);
            setter.FailWith = 0;
            setter.Calls.Clear();
            watcher.PerformReassert();
            Assert.Equal(2, setter.Calls.Count);
            Assert.True(IpcSerializer.DeserializePayload<Result>(restore.Handle(request))!.Success);
            setter.Calls.Clear();
            watcher.PerformReassert();
            Assert.Empty(setter.Calls);
            Assert.False(intent.Load().ProtectionEnabled);
        }
        finally { System.IO.File.Delete(intentPath); RemoveTempStore(path); }
    }

    [Fact]
    public void Fresh_apply_handler_rejects_a_pending_conflict_before_enabling_watcher_intent()
    {
        var id = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(id, "192.0.2.1"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        var intentPath = System.IO.Path.ChangeExtension(path, ".intent");
        try
        {
            Assert.True(new WindowsDnsAdapterConfigurator(query, setter, store).ApplyLoopbackToAllAdapters().Success);
            query.Adapters[0] = Eth(id, "192.0.2.99", "::1");
            var intent = new ProtectionStateStore(intentPath);
            intent.Save(new(false, false, false));
            setter.Calls.Clear();
            var fresh = new WindowsDnsAdapterConfigurator(query, setter, store);
            var apply = new ApplyDnsToAllAdaptersHandler(fresh, new ProtectionStateWriter(intent));
            var result = IpcSerializer.DeserializePayload<Result>(apply.Handle(new(IpcCommandType.ApplyDnsToAllAdapters, null)));
            Assert.Equal(IpcErrorCode.Conflict, result!.Code);
            Assert.False(intent.Load().ProtectionEnabled);
            using var watcher = new NetworkChangeWatcher(fresh, intent, NullLogger<NetworkChangeWatcher>.Instance,
                SystemDebounceTimer.Create, registerNativeWatches: false);
            watcher.PerformReassert();
            Assert.Empty(setter.Calls);
        }
        finally { System.IO.File.Delete(intentPath); RemoveTempStore(path); }
    }

    [Fact]
    public void Reassert_adds_new_adapter_to_backup_and_retains_original_adapter_snapshot()
    {
        var first = Guid.NewGuid();
        var added = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(first, "192.0.2.11"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.True(cfg.ApplyLoopbackToAllAdapters().Success);
            query.Adapters.Clear();
            query.Adapters.Add(Eth(first, "127.0.0.1", "::1"));
            query.Adapters.Add(Eth(added, "2001:db8::9", "2001:db8::12"));
            Assert.True(cfg.ReassertLoopback().Success);
            var snapshots = store.Load()!.Interfaces.ToDictionary(s => Guid.Parse(s.InterfaceGuid));
            Assert.Equal(new[] { "192.0.2.11" }, snapshots[first].Ipv4Servers);
            Assert.Equal(new[] { "2001:db8::9", "2001:db8::12" }, snapshots[added].Ipv6Servers);
            Assert.False(snapshots[added].WasIpv4Static);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Reassert_with_unreadable_existing_backup_leaves_dns_and_evidence_as_found()
    {
        var query = new FakeQuery();
        query.Adapters.Add(Eth(Guid.NewGuid(), "192.0.2.11"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            System.IO.File.WriteAllText(path, "truncated");
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            Assert.False(cfg.ReassertLoopback().Success);
            Assert.Empty(setter.Calls);
            Assert.Equal("truncated", System.IO.File.ReadAllText(path));
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Reassert_mapsSetterFailure_toOperationFailed()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        var setter = new FakeSetter(query) { FailWith = 5 };   // ERROR_ACCESS_DENIED
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            var result = cfg.ReassertLoopback();

            Assert.False(result.Success);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
            Assert.Contains("Win32 error 5", result.Message);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Reassert_pinsLoopback_withoutChangingTheBackup()
    {
        var eth = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store);
            cfg.ApplyLoopbackToAllAdapters();
            var before = store.Load();
            setter.Calls.Clear();

            var result = cfg.ReassertLoopback();

            Assert.True(result.Success);
            Assert.Contains(setter.Calls, c => c.Guid == eth && !c.Ipv6 && c.Server == "127.0.0.1");
            Assert.Contains(setter.Calls, c => c.Guid == eth && c.Ipv6 && c.Server == "::1");
            // Backup unchanged by a reassert.
            var after = store.Load();
            Assert.Equal(before!.Interfaces.Single().Ipv4Servers, after!.Interfaces.Single().Ipv4Servers);
        }
        finally { RemoveTempStore(path); }
    }

    [Fact]
    public void Skip_predicate_excludesTheProxyOwnAdapter()
    {
        var eth = Guid.NewGuid();
        var proxyAdapter = Guid.NewGuid();
        var query = new FakeQuery();
        query.Adapters.Add(Eth(eth, "8.8.8.8"));
        query.Adapters.Add(Eth(proxyAdapter, "8.8.8.8"));
        var setter = new FakeSetter(query);
        var store = TempStore(out var path);
        try
        {
            // Skip Loopback OR the proxy's own adapter GUID.
            var cfg = new WindowsDnsAdapterConfigurator(query, setter, store,
                a => a.Type == System.Net.NetworkInformation.NetworkInterfaceType.Loopback || a.Guid == proxyAdapter);

            cfg.ApplyLoopbackToAllAdapters();

            Assert.DoesNotContain(setter.Calls, c => c.Guid == proxyAdapter);
            Assert.Contains(setter.Calls, c => c.Guid == eth);
            Assert.Single(store.Load()!.Interfaces);   // only eth captured
        }
        finally { RemoveTempStore(path); }
    }

    [Trait("Category", "ManualIntegration")]
    [DisposableVmFact]
    public void Apply_then_Restore_onRealAdapters_roundTrips()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 0, 19041)) return;
        var adapters = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback && Guid.TryParse(n.Id, out _))
            .SelectMany(n => new[] { LiveAdapterDns.Read(Guid.Parse(n.Id), false), LiveAdapterDns.Read(Guid.Parse(n.Id), true) }).ToArray();
        Assert.NotEmpty(adapters);
        var store = TempStore(out var path);
        try
        {
            var cfg = new WindowsDnsAdapterConfigurator(store);
            var apply = cfg.ApplyLoopbackToAllAdapters();
            Assert.True(apply.Success, apply.Message);
            Assert.True(cfg.IsLoopbackApplied());
            foreach (var family in adapters) family.AssertLoopback();

            var restore = cfg.RestoreDns();
            Assert.True(restore.Success, restore.Message);
            Assert.False(cfg.IsLoopbackApplied());
            foreach (var family in adapters)
            {
                // IC-7 deliberately drops stale product loopback pins from a new backup.
                var expected = family.Servers.Select(IPAddress.Parse).Where(ip => !IPAddress.IsLoopback(ip));
                Assert.Equal(expected, LiveAdapterDns.Read(family.Guid, family.Ipv6).Servers.Select(IPAddress.Parse));
            }
        }
        finally
        {
            LiveAdapterDns.RestoreAll(adapters);
            RemoveTempStore(path);
        }
    }
}
