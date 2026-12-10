using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.CSharp.RuntimeBinder;

namespace DnsCryptControl.Service.Windows;

/// <summary>
/// Live <see cref="IFirewallRuleStore"/> backed by the Windows Defender Firewall COM API, late-bound
/// via ProgIDs (no NetFwTypeLib reference) and driven with <c>dynamic</c> (the COM objects derive
/// from IDispatch). Requires elevation (LocalSystem) and the Windows Firewall service (MpsSvc).
///
/// <para><b>PROPERTY ORDER (mandatory):</b> Protocol MUST be set BEFORE RemotePorts — each property
/// write re-validates the rule and remote ports are invalid without a protocol. Verified order:
/// Name, Description, Direction=2 (OUT), Protocol, RemotePorts, RemoteAddresses="*",
/// Action=0 (BLOCK), Profiles=0x7FFFFFFF (ALL), Enabled=true.</para>
///
/// <para>NOTE: <c>dynamic</c> over COM relies on the DLR (Microsoft.CSharp) and does NOT work under
/// PublishAot/aggressive trimming. The service is a normal JIT CoreCLR publish, so this is fine.</para>
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class ComFirewallRuleStore : IFirewallRuleStore
{
    private const int DirectionOutbound = 2;                     // NET_FW_RULE_DIR_OUT
    private const int ActionBlock       = 0;                     // NET_FW_ACTION_BLOCK
    private const int ProfilesAll       = unchecked((int)0x7FFFFFFF); // NET_FW_PROFILE2_ALL
    private const int KnownProfiles = 1 | 2 | 4;                 // Domain, Private, Public
    private const int ModifyStateOk = 0;                         // NET_FW_MODIFY_STATE_OK

    private static dynamic CreatePolicy()
    {
        var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        return Activator.CreateInstance(t)!;
    }

    public void Add(FirewallRuleDescriptor descriptor)
    {
        dynamic policy = CreatePolicy();
        dynamic rules = policy.Rules;

        // Idempotent: drop any stale same-named rule first (no effect if absent).
        try { rules.Remove(descriptor.Name); }
        catch (COMException) { /* absent */ }

        var rt = Type.GetTypeFromProgID("HNetCfg.FWRule", throwOnError: true)!;
        dynamic rule = Activator.CreateInstance(rt)!;

        // Property order is load-bearing: Protocol MUST precede RemotePorts.
        rule.Name            = descriptor.Name;
        rule.Description     = descriptor.Description;
        rule.Direction       = DirectionOutbound;         // OUT
        rule.Protocol        = descriptor.Protocol;       // MUST be set before RemotePorts
        rule.RemotePorts     = descriptor.RemotePorts;    // after Protocol
        rule.RemoteAddresses = "*";                       // all remote addresses
        rule.Action          = ActionBlock;               // BLOCK
        rule.Profiles        = ProfilesAll;               // all profiles
        rule.Enabled         = true;

        rules.Add(rule);
    }

    public void Remove(string name)
    {
        dynamic policy = CreatePolicy();
        dynamic rules = policy.Rules;
        try { rules.Remove(name); }
        catch (COMException) { /* absent or denied; Remove is a no-op if the rule is missing */ }
    }

    public IReadOnlyCollection<string> ListNames() => ReadNames(strict: false);
    public IReadOnlyCollection<string> ListNamesForEgress() => ReadNames(strict: true);

    public bool? CanEnforceLocalRules()
    {
        try { return ReadPolicyEnforcement((INetFwPolicy2)CreatePolicy()); }
        catch (Exception ex) when (IsObservationFailure(ex)) { return null; }
    }

    public bool AreRulesEffective(IReadOnlyCollection<FirewallRuleDescriptor> expected)
    {
        try
        {
            object policy = CreatePolicy();
            if (ReadPolicyEnforcement((INetFwPolicy2)policy) != true) return false;

            var byName = expected.ToDictionary(rule => rule.Name, StringComparer.OrdinalIgnoreCase);
            var verified = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            dynamic rules = ((dynamic)policy).Rules;
            foreach (dynamic rule in rules)
            {
                string name = rule.Name;
                if (!byName.TryGetValue(name, out var descriptor)) continue;
                if (!verified.Add(name) || !MatchesRule((object)rule, descriptor)) return false;
            }

            return verified.Count == byName.Count;
        }
        catch (Exception ex) when (IsObservationFailure(ex)) { return false; }
    }

    private static bool? ReadPolicyEnforcement(INetFwPolicy2 policy)
    {
        if (policy.GetCurrentProfileTypes(out int activeProfiles) != 0) return null;
        if (activeProfiles == 0 || (activeProfiles & ~KnownProfiles) != 0) return false;

        int modifyResult = policy.GetLocalPolicyModifyState(out int modifyState);
        if (modifyResult < 0) return null;
        // S_FALSE with ModifyStateOk means that local policy applies to only some active profiles.
        if (modifyResult != 0 || modifyState != ModifyStateOk) return false;

        for (int profile = 1; profile <= KnownProfiles; profile <<= 1)
        {
            if ((activeProfiles & profile) == 0) continue;
            if (policy.GetFirewallEnabled(profile, out bool enabled) != 0 ||
                policy.GetExcludedInterfaces(profile, out object? excluded) != 0)
                return null;
            if (!enabled || !IsEmptyList(excluded)) return false;
        }

        return true;
    }

    internal static bool MatchesRule(object observation, FirewallRuleDescriptor expected)
    {
        dynamic rule = observation;
        return (bool)rule.Enabled &&
            (int)rule.Direction == DirectionOutbound &&
            (int)rule.Action == ActionBlock &&
            (int)rule.Protocol == expected.Protocol &&
            (string)rule.RemotePorts == expected.RemotePorts &&
            (int)rule.Profiles is ProfilesAll or KnownProfiles &&
            string.IsNullOrEmpty((string?)rule.Grouping) &&
            string.IsNullOrEmpty((string?)rule.ApplicationName) &&
            string.IsNullOrEmpty((string?)rule.ServiceName) &&
            IsUnrestricted((string?)rule.LocalAddresses) &&
            IsUnrestricted((string?)rule.RemoteAddresses) &&
            IsUnrestricted((string?)rule.LocalPorts) &&
            string.Equals((string?)rule.InterfaceTypes, "All", StringComparison.OrdinalIgnoreCase) &&
            IsEmptyList((object?)rule.Interfaces);
    }

    private static bool IsUnrestricted(string? filter) => string.IsNullOrEmpty(filter) || filter == "*";

    private static bool IsEmptyList(object? value) => value is null or Array { Length: 0 };

    private static bool IsObservationFailure(Exception ex) =>
        ex is COMException or RuntimeBinderException or InvalidOperationException or InvalidCastException
            or UnauthorizedAccessException or ArgumentException;

    private static List<string> ReadNames(bool strict)
    {
        dynamic policy = CreatePolicy();
        dynamic rules = policy.Rules;
        var names = new List<string>();
        foreach (dynamic r in rules)
        {
            string rn;
            try { rn = r.Name; }
            catch (Exception) when (!strict) { continue; } // display tolerates a foreign/corrupt rule
            if (strict && string.IsNullOrEmpty(rn)) throw new InvalidOperationException("A firewall rule could not be identified.");
            names.Add(rn);
        }
        return names;
    }

    // Method order follows INetFwPolicy2 in the Windows SDK's netfw.idl. PreserveSig keeps
    // S_FALSE distinct from S_OK for LocalPolicyModifyState.
    [ComImport, Guid("98325047-C671-4174-8D81-DEFCD3F03186")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface INetFwPolicy2
    {
        [PreserveSig] int GetCurrentProfileTypes(out int profiles);
        [PreserveSig] int GetFirewallEnabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] out bool enabled);
        [PreserveSig] int SetFirewallEnabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] bool enabled);
        [PreserveSig] int GetExcludedInterfaces(int profile, [MarshalAs(UnmanagedType.Struct)] out object? interfaces);
        [PreserveSig] int SetExcludedInterfaces(int profile, [MarshalAs(UnmanagedType.Struct)] object interfaces);
        [PreserveSig] int GetBlockAllInboundTraffic(int profile, [MarshalAs(UnmanagedType.VariantBool)] out bool block);
        [PreserveSig] int SetBlockAllInboundTraffic(int profile, [MarshalAs(UnmanagedType.VariantBool)] bool block);
        [PreserveSig] int GetNotificationsDisabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] out bool disabled);
        [PreserveSig] int SetNotificationsDisabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);
        [PreserveSig] int GetUnicastResponsesDisabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] out bool disabled);
        [PreserveSig] int SetUnicastResponsesDisabled(int profile, [MarshalAs(UnmanagedType.VariantBool)] bool disabled);
        [PreserveSig] int GetRules([MarshalAs(UnmanagedType.Interface)] out object rules);
        [PreserveSig] int GetServiceRestriction([MarshalAs(UnmanagedType.Interface)] out object restriction);
        [PreserveSig] int EnableRuleGroup(int profiles, [MarshalAs(UnmanagedType.BStr)] string group,
            [MarshalAs(UnmanagedType.VariantBool)] bool enable);
        [PreserveSig] int IsRuleGroupEnabled(int profiles, [MarshalAs(UnmanagedType.BStr)] string group,
            [MarshalAs(UnmanagedType.VariantBool)] out bool enabled);
        [PreserveSig] int RestoreLocalFirewallDefaults();
        [PreserveSig] int GetDefaultInboundAction(int profile, out int action);
        [PreserveSig] int SetDefaultInboundAction(int profile, int action);
        [PreserveSig] int GetDefaultOutboundAction(int profile, out int action);
        [PreserveSig] int SetDefaultOutboundAction(int profile, int action);
        [PreserveSig] int IsRuleGroupCurrentlyEnabled([MarshalAs(UnmanagedType.BStr)] string group,
            [MarshalAs(UnmanagedType.VariantBool)] out bool enabled);
        [PreserveSig] int GetLocalPolicyModifyState(out int state);
    }
}
