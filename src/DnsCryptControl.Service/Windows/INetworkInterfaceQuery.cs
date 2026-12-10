using System.Collections.Generic;
using System.Net.NetworkInformation;

namespace DnsCryptControl.Service.Windows;

[System.Flags]
internal enum IpBindings
{
    None = 0,
    IPv4 = 1,
    IPv6 = 2,
    Both = IPv4 | IPv6,
}

/// <summary>One enumerated network interface reduced to the fields the configurator needs.
/// <see cref="Guid"/> is parsed from <c>NetworkInterface.Id</c> (braced GUID), which the
/// IP Helper DNS API accepts by value. The callback reads configured per-family overrides only
/// when needed. DHCP-provided effective addresses are not static settings to replay.</summary>
internal sealed record AdapterInfo(
    System.Guid Guid,
    string Name,
    NetworkInterfaceType Type,
    System.Func<IReadOnlyList<string>> ReadConfiguredServers,
    IpBindings Bindings = IpBindings.Both);

/// <summary>Enumerates adapter identities independently of reading their DNS configuration.</summary>
internal interface INetworkInterfaceQuery
{
    /// <summary>Enumerate every adapter (including down/VPN/vEthernet), as <see cref="AdapterInfo"/>.</summary>
    IReadOnlyList<AdapterInfo> GetAdapters();

    /// <summary>Read saved-identity DNS overrides only when both Windows family keys still exist.</summary>
    IReadOnlyList<string>? ReadExistingDns(System.Guid id);
}
