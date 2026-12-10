using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Microsoft.Win32;
using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class IpHlpDnsApiTests
{
    private const uint Version1 = 1;
    private const ulong SettingIpv6 = 0x0001;
    private const ulong SettingNameServer = 0x0002;

    [Fact]
    public void BuildSetArguments_ipv4_set_usesNameServerFlagOnly_versionOne_nonEmpty()
    {
        var (version, flags, useEmpty) = IpHlpDnsFlags.BuildSetArguments(ipv6: false, clear: false);
        Assert.Equal(Version1, version);
        Assert.Equal(SettingNameServer, flags);
        Assert.False(useEmpty);
    }

    [Fact]
    public void BuildSetArguments_ipv6_set_orsInIpv6Flag()
    {
        var (version, flags, useEmpty) = IpHlpDnsFlags.BuildSetArguments(ipv6: true, clear: false);
        Assert.Equal(Version1, version);
        Assert.Equal(SettingIpv6 | SettingNameServer, flags);
        Assert.False(useEmpty);
    }

    [Fact]
    public void BuildSetArguments_ipv4_clear_keepsNameServerFlag_butEmptyNameServer()
    {
        var (version, flags, useEmpty) = IpHlpDnsFlags.BuildSetArguments(ipv6: false, clear: true);
        Assert.Equal(Version1, version);
        Assert.Equal(SettingNameServer, flags);
        Assert.True(useEmpty);
    }

    [Fact]
    public void BuildSetArguments_ipv6_clear_keepsBothFlags_butEmptyNameServer()
    {
        var (version, flags, useEmpty) = IpHlpDnsFlags.BuildSetArguments(ipv6: true, clear: true);
        Assert.Equal(Version1, version);
        Assert.Equal(SettingIpv6 | SettingNameServer, flags);
        Assert.True(useEmpty);
    }

    [DisposableVmFact]
    [Trait("Category", "ManualIntegration")]
    [SupportedOSPlatform("windows10.0.19041")]
    public void RoundTrip_setsLoopbackThenRestores_onFirstNonLoopbackAdapter()
    {
        if (!System.OperatingSystem.IsWindowsVersionAtLeast(10, 0, 0, 19041))
            return; // fail-closed surface is exercised by the unit tests; live test is a no-op pre-19041.

        var nic = NetworkInterface.GetAllNetworkInterfaces().First(n =>
            n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.OperationalStatus == OperationalStatus.Up &&
            n.Supports(NetworkInterfaceComponent.IPv4) && n.Supports(NetworkInterfaceComponent.IPv6));
        var guid = Guid.Parse(nic.Id);
        var profiles = new[] { LiveAdapterDns.Read(guid, false), LiveAdapterDns.Read(guid, true) };
        try
        {
            Assert.Equal(IpHlpDnsApi.NoError, IpHlpDnsApi.SetNameServer(guid, "127.0.0.1", ipv6: false));
            Assert.Equal(IpHlpDnsApi.NoError, IpHlpDnsApi.SetNameServer(guid, "::1", ipv6: true));
            foreach (var initial in profiles) initial.AssertLoopback();
            // Clear and observe each independent stack even when the guest originally used static DNS.
            foreach (var initial in profiles)
            {
                Assert.Equal(IpHlpDnsApi.NoError, IpHlpDnsApi.ClearToDhcp(guid, initial.Ipv6));
                Assert.Empty(LiveAdapterDns.Read(guid, initial.Ipv6).Servers);
            }
        }
        finally { LiveAdapterDns.RestoreAll(profiles); }
    }
}

/// <summary>Independent guest-only observer of the actual configured override rather than DHCP lease DNS.
/// Remembers the raw registry representation as well as ordered per-family addresses for fixture cleanup.</summary>
[SupportedOSPlatform("windows10.0.19041")]
internal sealed record LiveAdapterDns(Guid Guid, bool Ipv6, string? Raw)
{
    internal string[] Servers => Raw?.Split(new[] { ',', ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries) ?? [];
    private static string Key(Guid id, bool ipv6) =>
        $@"SYSTEM\CurrentControlSet\Services\{(ipv6 ? "Tcpip6" : "Tcpip")}\Parameters\Interfaces\{id:B}";

    internal static LiveAdapterDns Read(Guid id, bool ipv6)
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = root.OpenSubKey(Key(id, ipv6));
        if (key is null || !key.GetValueNames().Contains("NameServer", StringComparer.OrdinalIgnoreCase))
            return new(id, ipv6, null);
        Assert.Equal(RegistryValueKind.String, key.GetValueKind("NameServer"));
        var initial = new LiveAdapterDns(id, ipv6, Assert.IsType<string>(
            key.GetValue("NameServer", null, RegistryValueOptions.DoNotExpandEnvironmentNames)));
        Assert.All(initial.Servers, s => Assert.Equal(ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork,
            IPAddress.Parse(s).AddressFamily));
        return initial;
    }

    internal void AssertLoopback()
    {
        var expected = Ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        Assert.Equal(expected, IPAddress.Parse(Assert.Single(Read(Guid, Ipv6).Servers)));
        var nic = NetworkInterface.GetAllNetworkInterfaces().Single(n => System.Guid.TryParse(n.Id, out var id) && id == Guid);
        if (nic.OperationalStatus == OperationalStatus.Up)
            Assert.Contains(expected, nic.GetIPProperties().DnsAddresses);
    }

    internal void AssertModeAndOrder() =>
        Assert.Equal(Servers.Select(IPAddress.Parse), Read(Guid, Ipv6).Servers.Select(IPAddress.Parse));

    internal static void RestoreAll(IEnumerable<LiveAdapterDns> profiles)
    {
        var errors = new List<Exception>();
        foreach (var initial in profiles)
        {
            try { initial.Restore(); }
            catch (Exception ex) { errors.Add(ex); } // attempt both families on all affected adapters
        }
        if (errors.Count != 0) throw new AggregateException("Guest DNS cleanup failed", errors);
    }

    private void Restore()
    {
        var actual = Read(Guid, Ipv6);
        if (actual.Raw == Raw) return;
        if (!actual.Servers.Select(IPAddress.Parse).SequenceEqual(Servers.Select(IPAddress.Parse)))
        {
            uint code = Servers.Length == 0 ? IpHlpDnsApi.ClearToDhcp(Guid, Ipv6)
                : IpHlpDnsApi.SetNameServer(Guid, string.Join(",", Servers), Ipv6);
            Assert.Equal(IpHlpDnsApi.NoError, code);
        }
        AssertModeAndOrder();
        // IP Helper can normalize delimiters or turn an absent value into an empty REG_SZ.
        // The configured mode/list is already restored. Put back its exact original representation.
        if (Read(Guid, Ipv6).Raw != Raw)
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = root.OpenSubKey(Key(Guid, Ipv6), writable: true);
            Assert.NotNull(key);
            if (Raw is null) key.DeleteValue("NameServer", throwOnMissingValue: false);
            else key.SetValue("NameServer", Raw, RegistryValueKind.String);
        }
        Assert.Equal(Raw, Read(Guid, Ipv6).Raw);
    }
}
