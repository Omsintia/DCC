using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace DnsCryptControl.Service.Windows;

/// <summary>
/// Production <see cref="IFirewallRuleStore"/> composite: the Windows Defender Firewall COM API
/// (<see cref="ComFirewallRuleStore"/>) is the primary backend, with <see cref="NetshFirewallRuleStore"/>
/// as a fallback for the mutating Add/Remove paths when the COM API is unavailable (e.g. MpsSvc not
/// reachable / COM activation fails). This is the composite I3 registers for <see cref="IFirewallKillSwitch"/>.
///
/// <para><b>Add / Remove:</b> attempt the COM backend first; on a COM-activation/invocation failure
/// (<see cref="COMException"/>) retry through netsh. Either backend is idempotent (Remove-before-Add,
/// no effect if absent), so a COM partial failure followed by a netsh retry cannot corrupt state.</para>
///
/// <para>Policy and rule observations use COM exclusively. The netsh fallback can mutate
/// rules, but its results alone cannot prove enforcement.</para>
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class ComOrNetshFirewallRuleStore : IFirewallRuleStore
{
    private readonly IFirewallRuleStore _com;
    private readonly IFirewallRuleStore _netsh;

    /// <summary>Production ctor: real COM primary + real netsh fallback.</summary>
    public ComOrNetshFirewallRuleStore()
        : this(new ComFirewallRuleStore(), new NetshFirewallRuleStore())
    {
    }

    /// <summary>Test/seam ctor: inject the two backends to exercise the COM→netsh fallback routing.</summary>
    internal ComOrNetshFirewallRuleStore(IFirewallRuleStore com, IFirewallRuleStore netsh)
    {
        ArgumentNullException.ThrowIfNull(com);
        ArgumentNullException.ThrowIfNull(netsh);
        _com = com;
        _netsh = netsh;
    }

    public void Add(FirewallRuleDescriptor rule)
    {
        try
        {
            _com.Add(rule);
        }
        catch (COMException)
        {
            // COM API unavailable (activation/invocation failure) — fall back to netsh.
            _netsh.Add(rule);
        }
    }

    public void Remove(string name)
    {
        try
        {
            _com.Remove(name);
        }
        catch (COMException)
        {
            _netsh.Remove(name);
        }
    }

    public IReadOnlyCollection<string> ListNames() => _com.ListNames();

    public IReadOnlyCollection<string> ListNamesForEgress() => _com.ListNamesForEgress();

    public bool? CanEnforceLocalRules() => _com.CanEnforceLocalRules();

    public bool AreRulesEffective(IReadOnlyCollection<FirewallRuleDescriptor> rules) =>
        _com.AreRulesEffective(rules);
}
