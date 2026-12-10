using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;
using DnsCryptControl.Service.Windows.Registry;
using Microsoft.Win32;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class RegistryLeakMitigationPolicyLiveTests
{
    /// <summary>
    /// End-to-end round-trip test against the real HKLM registry and Dnscache SCM.
    /// Requires elevation (LocalSystem or Administrator) to write HKLM policy +
    /// Dnscache\Parameters. Excluded from the CI gate; run manually to verify the live path.
    /// </summary>
    [DisposableVmFact]
    [Trait("Category", "ManualIntegration")]
    public void Live_enableThenDisable_restoresOriginalPolicyValues()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var smhnr = LivePolicyValue.Capture(hklm, RegistryLeakMitigationPolicy.DnsClientSubKey, RegistryLeakMitigationPolicy.SmhnrValueName);
        var parallel = LivePolicyValue.Capture(hklm, RegistryLeakMitigationPolicy.DnscacheParametersSubKey, RegistryLeakMitigationPolicy.ParallelValueName);
        var temp = Path.Combine(
            Path.GetTempPath(), "DnsCryptLeakLive_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var backup = new DnsBackupStore(Path.Combine(temp, "backup.json"));
            var policy = new RegistryLeakMitigationPolicy(
                new Registry64Root(),
                backup,
                RegistryLeakMitigationPolicy.BestEffortRestartDnscache);

            var enable = policy.SetLeakMitigations(true);
            Assert.True(enable.Success);
            Assert.True(policy.AreLeakMitigationsEnabled());
            (smhnr with { Kind = RegistryValueKind.DWord, Data = 1 }).AssertCurrent(hklm);
            (parallel with { Kind = RegistryValueKind.DWord, Data = 1 }).AssertCurrent(hklm);
            // Dnscache cannot be stopped at runtime → reboot is the expected advisory on real hardware.
            Assert.Equal(RebootAdvisory.Recommended, enable.Value);

            var disable = policy.SetLeakMitigations(false);
            Assert.True(disable.Success);
            smhnr.AssertCurrent(hklm);
            parallel.AssertCurrent(hklm);
        }
        finally
        {
            LivePolicyValue.RestoreAll(hklm, smhnr, parallel);
            try { if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true); } catch (IOException) { }
        }
    }
}

// This snapshot is taken independently of the product backup, including unexpanded REG_EXPAND_SZ data.
internal sealed record LivePolicyValue(string SubKey, string Name, RegistryValueKind? Kind, object? Data)
{
    public static LivePolicyValue Capture(RegistryKey root, string subKey, string name)
    {
        using var key = root.OpenSubKey(subKey);
        if (key is null || !key.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase))
            return new(subKey, name, null, null);

        var data = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames)
            ?? throw new InvalidDataException($"Cannot capture the original registry data for {subKey}\\{name}.");
        return new(subKey, name, key.GetValueKind(name), data);
    }

    private bool Matches(LivePolicyValue other) =>
        Kind == other.Kind && StructuralComparisons.StructuralEqualityComparer.Equals(Data, other.Data);

    public void AssertCurrent(RegistryKey root) =>
        Assert.True(Matches(Capture(root, SubKey, Name)), $"Unexpected registry value, type or presence for {SubKey}\\{Name}.");

    public static void RestoreAll(RegistryKey root, params LivePolicyValue[] values)
    {
        var failures = new List<Exception>();
        foreach (var prior in values)
        {
            try { prior.RestoreIfChanged(root); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                System.Security.SecurityException or ArgumentException or Xunit.Sdk.XunitException)
            {
                failures.Add(ex);
            }
        }
        if (failures.Count > 0) throw new AggregateException("Could not restore all test policy values.", failures);
    }

    private void RestoreIfChanged(RegistryKey root)
    {
        if (Matches(Capture(root, SubKey, Name))) return;
        if (Kind is { } kind)
        {
            using var key = root.CreateSubKey(SubKey, writable: true);
            key.SetValue(Name, Data!, kind);
        }
        else
        {
            using var key = root.OpenSubKey(SubKey, writable: true);
            key?.DeleteValue(Name, throwOnMissingValue: false);
        }
        AssertCurrent(root);
    }
}
