using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Ipc.Security;
using DnsCryptControl.Service.State;

namespace DnsCryptControl.Service.Windows;

/// <summary>
/// Accepts the installed sibling UI only when its apphost and managed entry assembly
/// have allowed signatures and the installation's access controls protect its contents.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WinVerifyTrustCallerVerifier : ICallerVerifier
{
    private readonly SignerAllowList _allowList;
    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    public WinVerifyTrustCallerVerifier(SignerAllowList allowList)
    {
        ArgumentNullException.ThrowIfNull(allowList);
        _allowList = allowList;
    }

    public bool IsTrusted(CallerIdentity caller)
    {
        try
        {
            var helper = new DirectoryInfo(AppContext.BaseDirectory);
            return HasProtectedInstallation(helper) && VerifyInstalledCaller(helper.FullName, caller.ImagePath,
                pin => IsProtected(pin.GetAccessControl(), true) && HasAllowedSignature(pin));
        }
        catch (System.Exception)
        {
            return false; // any failure => not trusted (fail closed; suppressed in .editorconfig)
        }
    }

    internal static bool VerifyInstalledCaller(string helperDirectory, string? callerPath, Func<FileStream, bool> verifyFile)
    {
        var helper = new DirectoryInfo(helperDirectory);
        if (!string.Equals(helper.Name, "helper", StringComparison.OrdinalIgnoreCase) || helper.Parent is null)
            return false;
        var image = Path.Combine(helper.Parent.FullName, "ui", "DnsCryptControl.UI.exe");
        if (!string.Equals(image, callerPath, StringComparison.OrdinalIgnoreCase)) return false;

        using var host = File.OpenRead(image);
        var installedIdentity = WindowsFileIdentity.VerifyLocalFile(host.SafeFileHandle, image);
        if (!string.Equals(image, callerPath, StringComparison.Ordinal))
        {
            // Windows also supports case-sensitive directories. Compare file IDs when the spelling differs.
            using var caller = File.OpenRead(callerPath!);
            if (WindowsFileIdentity.VerifyLocalFile(caller.SafeFileHandle, image) != installedIdentity) return false;
        }
        var assembly = Path.ChangeExtension(image, ".dll");
        using var managed = File.OpenRead(assembly);
        WindowsFileIdentity.VerifyLocalFile(managed.SafeFileHandle, assembly);
        return verifyFile(host) && verifyFile(managed);
    }

    internal bool HasAllowedSignature(FileStream pin)
    {
        var valid = NativeMethods.VerifyAuthenticode(pin.Name);
        return Decide(valid, valid ? NativeMethods.ExtractSignerThumbprint(pin.Name) : null);
    }

    private static bool HasProtectedInstallation(DirectoryInfo helper)
    {
        if (helper.Parent is not { } installation) return false;
        var ui = new DirectoryInfo(Path.Combine(installation.FullName, "ui"));
        ManagedTransactionStorage.CheckPath(helper.FullName);
        ManagedTransactionStorage.CheckPath(ui.FullName);
        const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
        if (!IsProtected(helper.GetAccessControl(sections), true) || !IsProtected(ui.GetAccessControl(sections), true))
            return false;
        for (var parent = installation; parent is not null; parent = parent.Parent)
        {
            if (!IsProtected(parent.GetAccessControl(sections), parent == installation)) return false;
        }
        return true;
    }

    private static bool IsProtected(FileSystemSecurity security, bool packageContents) =>
        HasProtectedAcl(new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0), packageContents);

    internal static bool HasProtectedAcl(RawSecurityDescriptor security, bool packageContents)
    {
        if (security.Owner is null || !TrustedOwner(security.Owner) || security.DiscretionaryAcl is null) return false;
        // Above the installation, creating unrelated children is harmless; replacing our subtree isn't.
        var forbidden = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        if (packageContents) forbidden |= FileSystemRights.Write;
        const int genericAll = 0x10000000;
        const int genericWrite = 0x40000000;
        int mask = (int)forbidden | genericAll | (packageContents ? genericWrite : 0);
        foreach (GenericAce entry in security.DiscretionaryAcl)
        {
            if ((entry.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (entry is not QualifiedAce ace) return false;
            if (ace.AceQualifier == AceQualifier.AccessAllowed && (ace.AccessMask & mask) != 0 &&
                !TrustedOwner(ace.SecurityIdentifier)) return false;
        }
        return true;
    }

    private static bool TrustedOwner(SecurityIdentifier sid) =>
        sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
        sid.Equals(TrustedInstaller);

    /// <summary>Pure decision: trusted iff the signature is valid AND the extracted signer
    /// thumbprint is on the allow-list.</summary>
    internal bool Decide(bool valid, string? thumbprint) =>
        valid && thumbprint is not null && _allowList.IsAllowed(thumbprint);
}
