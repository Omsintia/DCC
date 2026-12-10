using System;
using System.Linq;
using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class NetshFirewallRuleStoreTests
{
    [Fact]
    public void BuildNetshCommand_usesAbsoluteSystem32Path_argumentList_noShell()
    {
        if (!OperatingSystem.IsWindows()) return;

        var psi = NetshFirewallRuleStore.BuildNetshCommand(
            "advfirewall", "firewall", "add", "rule",
            "name=DnsCryptControl KillSwitch UDP53",
            "dir=out", "action=block", "protocol=UDP", "remoteport=53",
            "profile=any", "enable=yes");

        var expectedNetsh = System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");

        Assert.Equal(expectedNetsh, psi.FileName);
        Assert.True(System.IO.Path.IsPathFullyQualified(psi.FileName));
        Assert.False(psi.UseShellExecute);
        Assert.True(psi.CreateNoWindow);
        Assert.Empty(psi.Arguments); // never the concatenated form (CWE-78)
        // The space-containing "name=..." token is one verbatim ArgumentList element (no manual quoting).
        Assert.Contains("name=DnsCryptControl KillSwitch UDP53", psi.ArgumentList.ToArray());
        Assert.Equal("advfirewall", psi.ArgumentList[0]);
    }

    [Fact]
    public void BuildNetshCommand_doesNotRedirectStdoutOrStderr()
    {
        if (!OperatingSystem.IsWindows()) return;

        // The output is never consumed; redirecting without draining the pipes can deadlock the SYSTEM
        // service on the revert path (netsh blocks on a full ~4KB pipe while we block on WaitForExit).
        // CreateNoWindow + UseShellExecute=false already suppress any console window, so no pipe is needed.
        var psi = NetshFirewallRuleStore.BuildNetshCommand(
            "advfirewall", "firewall", "delete", "rule", "name=DnsCryptControl KillSwitch UDP53");

        Assert.False(psi.RedirectStandardOutput);
        Assert.False(psi.RedirectStandardError);
        Assert.False(psi.UseShellExecute);
        Assert.True(psi.CreateNoWindow);
    }

    [Trait("Category", "ManualIntegration")]
    [DisposableVmFact]
    public void Netsh_addRemoveDetect_roundTrip_onLiveFirewall()
    {
        if (!OperatingSystem.IsWindows()) return;
        // Requires the confirmed disposable-VM harness, elevation and the Windows Firewall service.

        var netsh = new NetshFirewallRuleStore();
        var observer = new ComFirewallRuleStore();
        var prefix = $"DnsCryptControl manual netsh test {Guid.NewGuid():N}";
        var rules = new[]
        {
            new FirewallRuleDescriptor(prefix + " UDP", "Manual netsh test", 17, "64531"),
            new FirewallRuleDescriptor(prefix + " TCP", "Manual netsh test", 6, "64532"),
            new FirewallRuleDescriptor(prefix + " TCP alternate", "Manual netsh test", 6, "64533"),
        };
        var before = observer.ListNamesForEgress();
        Assert.All(rules, rule => Assert.DoesNotContain(rule.Name, before));
        try
        {
            foreach (var rule in rules) netsh.Add(rule);
            var added = observer.ListNamesForEgress();
            Assert.All(rules, rule => Assert.Contains(rule.Name, added));

            foreach (var rule in rules) netsh.Remove(rule.Name);
            var removed = observer.ListNamesForEgress();
            Assert.All(rules, rule => Assert.DoesNotContain(rule.Name, removed));
        }
        finally
        {
            // Cleanup via the independent store even if netsh or an assertion failed midway.
            foreach (var rule in rules) observer.Remove(rule.Name);
            var remaining = observer.ListNamesForEgress();
            Assert.All(rules, rule => Assert.DoesNotContain(rule.Name, remaining));
        }
    }
}
