using System;
using System.Collections.Generic;
using System.Linq;
using System.IO;
using System.Security;
using DnsCryptControl.Service.Windows.Registry;
using Microsoft.Win32;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;

namespace DnsCryptControl.Service.Windows;

/// <summary>
/// Pins each bound IP family on eligible network interfaces to the loopback proxy (IPv4 127.0.0.1 or IPv6 ::1)
/// statically, captures prior per-interface DNS into the backup, and restores it on revert.
/// Enumerates ALL adapters (including down/VPN/vEthernet — a down adapter that later comes up with
/// DHCP DNS would otherwise leak); SKIPs <see cref="NetworkInterfaceType.Loopback"/> and the
/// proxy's own adapter (a configurable GUID predicate). OS-touching work is behind
/// <see cref="INetworkInterfaceQuery"/> + <see cref="IInterfaceDnsSetter"/> so the
/// selection/backup/restore logic is unit-testable. Runs as SYSTEM.
///
/// IC-5: DNS server strings from the configured per-interface NameServer values are partitioned by address
/// family (IPv4 vs IPv6) before storing them in the backup, so each stack's prior state is
/// independently captured and restored.
///
/// IC-6: Backup capture is performed exclusively via
/// <see cref="DnsBackupStore.CaptureMissingInterfaces"/> — the single gated path that
/// enforces "never overwrite an existing un-restored backup" + the single-writer lock.
/// </summary>
[SupportedOSPlatform("windows10.0.19041")]
public sealed class WindowsDnsAdapterConfigurator : IDnsAdapterConfigurator
{
    private const string LoopbackV4 = "127.0.0.1";
    private const string LoopbackV6 = "::1";

    private readonly INetworkInterfaceQuery _query;
    private readonly IInterfaceDnsSetter _setter;
    private readonly DnsBackupStore _backup;
    private readonly Func<AdapterInfo, bool> _skip;
    private readonly object _operationGate = new();
    public object ProtectionTransitionLock => _operationGate;

    /// <summary>Production ctor: real enumeration + real IP Helper setter, default skip = Loopback only.</summary>
    public WindowsDnsAdapterConfigurator(DnsBackupStore backup)
        : this(new SystemNetworkInterfaceQuery(), new IpHlpInterfaceDnsSetter(), backup, skipPredicate: null) { }

    /// <summary>Test/seam ctor.</summary>
    internal WindowsDnsAdapterConfigurator(
        INetworkInterfaceQuery query,
        IInterfaceDnsSetter setter,
        DnsBackupStore backup,
        Func<AdapterInfo, bool>? skipPredicate = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(setter);
        ArgumentNullException.ThrowIfNull(backup);
        _query = query;
        _setter = setter;
        _backup = backup;
        // Default: skip the software loopback adapter only. Skipping the proxy's own adapter (if it has
        // one) is layered on by passing a wider predicate.
        _skip = skipPredicate ?? (a => a.Type == NetworkInterfaceType.Loopback);
    }

    private List<AdapterInfo> Eligible() =>
        _query.GetAdapters().Where(a => a.Bindings != IpBindings.None && !_skip(a)).ToList();

    private static string Braced(Guid g) => "{" + g.ToString().ToUpperInvariant() + "}";

    private static (List<string> ipv4, List<string> ipv6) SplitByFamily(IReadOnlyList<string> servers, bool omitLoopback = false)
    {
        var v4 = new List<string>();
        var v6 = new List<string>();
        foreach (var text in servers)
        {
            if (!IPAddress.TryParse(text, out var address))
                throw new InvalidDataException("A configured DNS server is not an IP address.");
            // IC-7: never save a stale loopback-only lock as the adapter's original DNS.
            if (omitLoopback && IPAddress.IsLoopback(address)) continue;
            (address.AddressFamily == AddressFamily.InterNetwork ? v4 : v6).Add(text);
        }
        return (v4, v6);
    }

    private static InterfaceDnsBackup BuildSlice(AdapterInfo a)
    {
        var (v4, v6) = SplitByFamily(a.ReadConfiguredServers(), omitLoopback: true);
        return new InterfaceDnsBackup
        {
            InterfaceGuid = Braced(a.Guid),
            WasIpv4Static = v4.Count > 0,
            Ipv4Servers = v4.Count > 0 ? v4 : null,
            WasIpv6Static = v6.Count > 0,
            Ipv6Servers = v6.Count > 0 ? v6 : null,
        };
    }

    /// <inheritdoc/>
    public PlatformResult ApplyLoopbackToAllAdapters()
    {
        lock (_operationGate)
        {
            return PinAdapters(explicitApply: true);
        }
    }

    /// <inheritdoc/>
    public PlatformResult ReassertLoopback()
    {
        lock (_operationGate)
        {
            return PinAdapters(explicitApply: false);
        }
    }

    public PlatformResult ValidateBeforeEnable()
    {
        lock (_operationGate)
        {
            try { return ValidatePending(Eligible()); }
            catch (Exception ex) when (IsReadFailure(ex))
            {
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Could not verify pending adapter DNS: {ex.Message}");
            }
        }
    }

    private PlatformResult ValidatePending(IReadOnlyList<AdapterInfo> eligible)
    {
        if (_backup.LoadForMutation() is not { Interfaces.Count: > 0 } pending) return PlatformResult.Ok();
        var prior = pending.Interfaces.ToDictionary(s => Guid.Parse(s.InterfaceGuid));
        foreach (var adapter in eligible)
        {
            if (!prior.TryGetValue(adapter.Guid, out var slice)) continue;
            var current = SplitByFamily(adapter.ReadConfiguredServers());
            if (!CanRestore(current.ipv4, slice.Ipv4Servers, LoopbackV4) || !CanRestore(current.ipv6, slice.Ipv6Servers, LoopbackV6))
                return PlatformResult.Fail(PlatformErrorKind.Conflict, $"Adapter {adapter.Guid} has a pending DNS backup and different current settings.");
        }
        return PlatformResult.Ok();
    }

    private PlatformResult PinAdapters(bool explicitApply)
    {
        try
        {
            var eligible = Eligible();
            if (explicitApply)
            {
                var valid = ValidatePending(eligible);
                if (!valid.Success) return valid;
            }
            _backup.CaptureMissingInterfaces(eligible, BuildSlice);
            foreach (var adapter in eligible)
            {
                var rc = ApplyOne(adapter);
                if (rc != 0)
                    return PlatformResult.Fail(PlatformErrorKind.OperationFailed,
                        $"SetInterfaceDnsSettings failed for {adapter.Name} ({Braced(adapter.Guid)}): Win32 error {rc}");
            }
            return PlatformResult.Ok();
        }
        catch (Exception ex) when (IsReadFailure(ex))
        {
            return PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Could not capture configured adapter DNS: {ex.Message}");
        }
    }

    /// <inheritdoc/>
    public PlatformResult RestoreDns()
    {
        lock (_operationGate)
        {
            try
            {
                var state = _backup.LoadForMutation();
                if (state is null || state.Interfaces.Count == 0) return PlatformResult.Ok();

                var adapters = Eligible().ToDictionary(a => a.Guid);
                var restored = new HashSet<Guid>();
                var result = PlatformResult.Ok();
                foreach (var slice in state.Interfaces)
                {
                    try
                    {
                        var guid = Guid.Parse(slice.InterfaceGuid);
                        if (!adapters.TryGetValue(guid, out var adapter))
                        {
                            if (IsAlreadyRestored(guid, slice)) restored.Add(guid);
                            else result = PlatformResult.Fail(PlatformErrorKind.NotFound,
                                $"Adapter {slice.InterfaceGuid} is unavailable and its DNS recovery could not be verified; its backup was kept.");
                            continue;
                        }

                        var current = SplitByFamily(adapter.ReadConfiguredServers());
                        var v4 = RestoreFamily(guid, false, current.ipv4, slice.WasIpv4Static, slice.Ipv4Servers);
                        var v6 = RestoreFamily(guid, true, current.ipv6, slice.WasIpv6Static, slice.Ipv6Servers);
                        if (v4.Success && v6.Success) restored.Add(guid);
                        else result = v4.Success ? v6 : v4;
                    }
                    catch (Exception ex) when (IsReadFailure(ex))
                    {
                        result = PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Could not restore configured DNS for {slice.InterfaceGuid}: {ex.Message}");
                    }
                }
                _backup.CompleteInterfaceRestores(restored);
                return result;
            }
            catch (Exception ex) when (IsReadFailure(ex))
            {
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Could not read or update the DNS backup: {ex.Message}");
            }
        }
    }

    private bool IsAlreadyRestored(Guid guid, InterfaceDnsBackup slice)
    {
        // A disconnected or retired adapter may still retain its configured DNS.
        // Discard the backup only when both persisted families match the original values.
        if (_query.ReadExistingDns(guid) is not { } servers) return false;
        var current = SplitByFamily(servers);
        return SameServers(current.ipv4, slice.Ipv4Servers) && SameServers(current.ipv6, slice.Ipv6Servers);
    }

    private PlatformResult RestoreFamily(Guid guid, bool ipv6, List<string> current, bool wasStatic, IReadOnlyList<string>? previous)
    {
        var family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        var prior = previous ?? Array.Empty<string>();
        if (SameServers(current, prior))
            return PlatformResult.Ok(); // already restored, including a retry after the other family failed
        string pin = ipv6 ? LoopbackV6 : LoopbackV4;
        if (!IsPin(current, pin))
            return PlatformResult.Fail(PlatformErrorKind.Conflict, $"DNS changed since protection was applied on {guid} ({family}); the current setting was preserved.");
        uint rc = wasStatic ? _setter.SetNameServer(guid, string.Join(",", prior), ipv6) : _setter.ClearToDhcp(guid, ipv6);
        return rc == 0 ? PlatformResult.Ok() : PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Restore failed for {guid} ({family}): Win32 error {rc}");
    }

    private static bool SameServers(IReadOnlyList<string> current, IReadOnlyList<string>? prior) =>
        current.Select(IPAddress.Parse).SequenceEqual((prior ?? Array.Empty<string>()).Select(IPAddress.Parse));

    private static bool IsPin(IReadOnlyList<string> current, string pin) =>
        current.Count == 1 && IPAddress.Parse(current[0]).Equals(IPAddress.Parse(pin));

    private static bool CanRestore(IReadOnlyList<string> current, IReadOnlyList<string>? prior, string pin) =>
        SameServers(current, prior) || IsPin(current, pin);

    private static bool IsReadFailure(Exception ex) => ex is IOException or InvalidDataException or UnauthorizedAccessException
        or SecurityException or NetworkInformationException or FormatException;

    /// <inheritdoc/>
    public bool IsLoopbackApplied() => _backup.Load() is { Interfaces.Count: > 0 };

    private uint ApplyOne(AdapterInfo adapter)
    {
        if ((adapter.Bindings & IpBindings.IPv4) != 0)
        {
            var rc = _setter.SetNameServer(adapter.Guid, LoopbackV4, ipv6: false);
            if (rc != 0) return rc;
        }
        return (adapter.Bindings & IpBindings.IPv6) != 0
            ? _setter.SetNameServer(adapter.Guid, LoopbackV6, ipv6: true)
            : 0;
    }
}

/// <summary>Enumerates interface identities and reads each stack's explicit static override.
/// Effective DnsAddresses also contains lease- and router-provided servers and cannot identify DHCP.</summary>
[SupportedOSPlatform("windows10.0.19041")]
internal sealed class SystemNetworkInterfaceQuery : INetworkInterfaceQuery
{
    private static readonly char[] ServerSeparators = [',', ' ', '\t', '\r', '\n'];
    private readonly Registry64Root _registry = new();

    public IReadOnlyList<AdapterInfo> GetAdapters()
    {
        var list = new List<AdapterInfo>();
        foreach (var (adapter, bindings) in WindowsIpInterfaces.Observe())
        {
            if (bindings == IpBindings.None) continue;
            var id = Guid.Parse(adapter.Id);
            list.Add(new AdapterInfo(id, adapter.Name, adapter.NetworkInterfaceType,
                () => ReadConfiguredServers(_registry, id), bindings));
        }
        return list;
    }

    public IReadOnlyList<string>? ReadExistingDns(Guid id)
    {
        var v4 = ReadConfiguredFamily(_registry, id, AddressFamily.InterNetwork);
        var v6 = ReadConfiguredFamily(_registry, id, AddressFamily.InterNetworkV6);
        return v4 is not null && v6 is not null ? [.. v4, .. v6] : null;
    }

    internal static IReadOnlyList<string> ReadConfiguredServers(IRegistryRoot registry, Guid guid) =>
        [.. ReadConfiguredFamily(registry, guid, AddressFamily.InterNetwork) ?? [],
         .. ReadConfiguredFamily(registry, guid, AddressFamily.InterNetworkV6) ?? []];

    private static string[]? ReadConfiguredFamily(IRegistryRoot registry, Guid guid, AddressFamily family)
    {
        var service = family == AddressFamily.InterNetwork ? "Tcpip" : "Tcpip6";
        var path = $@"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid:B}";
        using var key = registry.OpenSubKey(path, writable: false);
        if (key is null) return null;
        if (!key.GetValueNames().Contains("NameServer", StringComparer.OrdinalIgnoreCase)) return [];
        if (key.GetValueKind("NameServer") != RegistryValueKind.String || key.GetValue("NameServer") is not string raw)
            throw new InvalidDataException($"Unsupported configured DNS value for {guid} ({family}).");

        var servers = raw.Split(ServerSeparators, StringSplitOptions.RemoveEmptyEntries);
        foreach (var item in servers)
            if (!IPAddress.TryParse(item, out var ip) || ip.AddressFamily != family)
                throw new InvalidDataException($"Invalid configured DNS address for {guid} ({family}).");
        return servers;
    }
}

/// <summary>Real DNS-write seam over IpHlpDnsApi (verified R[0]/R[1]). Returns Win32 error codes.</summary>
[SupportedOSPlatform("windows10.0.19041")]
internal sealed class IpHlpInterfaceDnsSetter : IInterfaceDnsSetter
{
    public uint SetNameServer(Guid interfaceGuid, string serverList, bool ipv6) =>
        IpHlpDnsApi.SetNameServer(interfaceGuid, serverList, ipv6);

    public uint ClearToDhcp(Guid interfaceGuid, bool ipv6) =>
        IpHlpDnsApi.ClearToDhcp(interfaceGuid, ipv6);
}
