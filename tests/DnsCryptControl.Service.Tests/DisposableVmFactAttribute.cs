using System.Security;
using Microsoft.Win32;

namespace DnsCryptControl.Service.Tests;

/// <summary>A live Service test enabled only by a confirmed run of the disposable-guest harness.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class DisposableVmFactAttribute : FactAttribute
{
    internal const string RunVariable = "DNSCC_MANUAL_INTEGRATION";
    public DisposableVmFactAttribute() : this(Environment.GetEnvironmentVariable(RunVariable),
        OperatingSystem.IsWindows, () => File.Exists(@"C:\THROWAWAY_VM_OK.txt"), HasHyperVGuestId)
    {
    }

    internal DisposableVmFactAttribute(string? optIn, Func<bool> isWindows, Func<bool> hasGuestMarker, Func<bool> isHyperVGuest)
    {
        if (optIn == "1" && isWindows() && hasGuestMarker() && isHyperVGuest()) return;

        Skip = "Run the confirmed ManualIntegration harness inside the disposable Windows VM.";
    }

    private static bool HasHyperVGuestId()
    {
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var guest = machine.OpenSubKey(@"SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", writable: false);
            return guest?.GetValue("VirtualMachineId", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string raw &&
                Guid.TryParse(raw, out var id) && id != Guid.Empty;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException
                                   or PlatformNotSupportedException)
        {
            return false;
        }
    }
}
