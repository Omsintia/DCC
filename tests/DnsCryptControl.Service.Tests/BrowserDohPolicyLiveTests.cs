using System;
using System.IO;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;
using DnsCryptControl.Service.Windows.Registry;
using Microsoft.Win32;
using Xunit;

namespace DnsCryptControl.Service.Tests;

// Touches the real HKLM\SOFTWARE\Policies hive (Registry64 view). Requires Administrator/LocalSystem.
// Excluded from the default run by the Category filter; run manually to verify the live path.
public class BrowserDohPolicyLiveTests
{
    [DisposableVmFact]
    [Trait("Category", "ManualIntegration")]
    public void Enable_thenRevert_restoresOriginalBrowserPolicies_onLiveRegistry()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var chrome = LivePolicyValue.Capture(hklm, BrowserDohPolicy.ChromeKey, BrowserDohPolicy.ModeValue);
        var edge = LivePolicyValue.Capture(hklm, BrowserDohPolicy.EdgeKey, BrowserDohPolicy.ModeValue);
        var firefoxEnabled = LivePolicyValue.Capture(hklm, BrowserDohPolicy.FirefoxDohKey, "Enabled");
        var firefoxLocked = LivePolicyValue.Capture(hklm, BrowserDohPolicy.FirefoxDohKey, "Locked");
        bool hadFirefoxLeaf;
        using (var leaf = hklm.OpenSubKey(BrowserDohPolicy.FirefoxDohKey))
            hadFirefoxLeaf = leaf is not null;

        var temp = Path.Combine(Path.GetTempPath(), "DnsCryptCtlDohLive_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            var backup = new DnsBackupStore(Path.Combine(temp, "backup.json"));
            var reg = new Registry64Root();
            var policy = new BrowserDohPolicy(reg, backup);

            Assert.True(policy.SetBrowserDohPolicy(true).Success);
            Assert.True(policy.IsBrowserDohPolicyApplied());
            (chrome with { Kind = RegistryValueKind.String, Data = "off" }).AssertCurrent(hklm);
            (edge with { Kind = RegistryValueKind.String, Data = "off" }).AssertCurrent(hklm);
            (firefoxEnabled with { Kind = RegistryValueKind.DWord, Data = 0 }).AssertCurrent(hklm);
            (firefoxLocked with { Kind = RegistryValueKind.DWord, Data = 1 }).AssertCurrent(hklm);

            Assert.True(policy.SetBrowserDohPolicy(false).Success);

            chrome.AssertCurrent(hklm);
            edge.AssertCurrent(hklm);
            firefoxEnabled.AssertCurrent(hklm);
            firefoxLocked.AssertCurrent(hklm);
            using var leaf = hklm.OpenSubKey(BrowserDohPolicy.FirefoxDohKey);
            Assert.Equal(hadFirefoxLeaf, leaf is not null);
        }
        finally
        {
            try { LivePolicyValue.RestoreAll(hklm, chrome, edge, firefoxEnabled, firefoxLocked); }
            finally { RestoreFirefoxLeaf(hklm, hadFirefoxLeaf); }
            try { if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true); } catch (IOException) { }
        }
    }

    private static void RestoreFirefoxLeaf(RegistryKey root, bool originallyPresent)
    {
        bool missing;
        bool empty;
        using (var leaf = root.OpenSubKey(BrowserDohPolicy.FirefoxDohKey))
        {
            missing = leaf is null;
            empty = leaf is { ValueCount: 0, SubKeyCount: 0 };
        }
        if (originallyPresent && missing)
        {
            using var restored = root.CreateSubKey(BrowserDohPolicy.FirefoxDohKey, writable: true);
        }
        else if (!originallyPresent && empty)
        {
            root.DeleteSubKey(BrowserDohPolicy.FirefoxDohKey, throwOnMissingSubKey: false);
        }
    }
}
