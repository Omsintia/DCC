using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Service.State;

namespace DnsCryptControl.Service.Windows;

internal static class ManagedFilePermissions
{
    private const InheritanceFlags Children = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
    private const FileSystemRights ReadOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
    private const AccessControlSections TrustSections = AccessControlSections.Owner | AccessControlSections.Access;
    internal const AccessControlSections PublicationSections = TrustSections | AccessControlSections.Group;
    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    public static void EnsureRoot(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        var directory = new DirectoryInfo(path);
        if (!directory.Exists)
            directory.Create(NewDirectory(appReadable: true));
        ManagedTransactionStorage.CheckPath(path);
        var security = directory.GetAccessControl(TrustSections);
        using var identity = WindowsIdentity.GetCurrent();
        var trusted = TrustedWriters(identity);
        VerifyOwnerAndDacl(security, trusted);
        if (!AccessRules(security).Any(r => Excessive(r, trusted))) return;

        // Strip only untrusted write/control permissions. A restrictive root must not acquire
        // Users:Read when the service refreshes its protection; preserve denies and read scope.
        var replacement = new DirectorySecurity();
        replacement.SetAccessRuleProtection(true, false);
        foreach (var rule in AccessRules(security))
        {
            var rights = Excessive(rule, trusted) ? rule.FileSystemRights & ReadOnly : rule.FileSystemRights;
            if ((rights & ~FileSystemRights.Synchronize) != 0)
                replacement.AddAccessRule(new FileSystemAccessRule(rule.IdentityReference, rights, rule.InheritanceFlags,
                    rule.PropagationFlags, rule.AccessControlType));
        }
        foreach (var sid in trusted)
            replacement.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, Children, PropagationFlags.None, AccessControlType.Allow));
        directory.SetAccessControl(replacement);
        VerifyTrustedDirectory(path);
    }

    public static void EnsurePrivateDirectory(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        var dir = new DirectoryInfo(path);
        var acl = NewDirectory(appReadable: false);
        if (!dir.Exists)
            dir.Create(acl);
        ManagedTransactionStorage.CheckPath(path);
        using var identity = WindowsIdentity.GetCurrent();
        VerifyOwnerAndDacl(dir.GetAccessControl(TrustSections), TrustedWriters(identity));
        dir.SetAccessControl(acl);
        VerifyTrustedDirectory(path);
    }

    public static void VerifyTrustedDirectory(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        VerifyAccess(new DirectoryInfo(path).GetAccessControl(TrustSections));
    }

    public static FileSecurity ReadTrustedFileAccess(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return ReadTrustedFileAccess(stream, path);
    }

    internal static FileSecurity ReadTrustedFileAccess(FileStream stream, string path)
    {
        var security = ReadFileAccess(stream, path);
        VerifyAccess(security);
        return security;
    }

    internal static FileSecurity ReadFileAccess(FileStream stream, string path)
    {
        WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
        return stream.GetAccessControl();
    }

    internal static FileStream CreatePublicationFile(string path, FileSecurity? original)
    {
        const FileSystemRights rights = FileSystemRights.Write | FileSystemRights.ReadPermissions;
        var file = new FileInfo(path);
        return file.Create(FileMode.CreateNew, rights, FileShare.None, 4096, FileOptions.None, original);
    }

    internal static bool SameFileAccess(FileSecurity first, FileSecurity second)
        => ComparisonBytes(first).AsSpan().SequenceEqual(ComparisonBytes(second));

    internal static string AccessFingerprint(FileSecurity security) =>
        Convert.ToHexString(SHA256.HashData(ComparisonBytes(security)));

    private static byte[] ComparisonBytes(FileSecurity security)
    {
        var descriptor = ReadDescriptor(security);
        // Windows may stamp inheritance completion while persisting an otherwise unchanged
        // descriptor. Owner, group, protection, other flags and ordered ACE bytes remain required.
        descriptor.SetFlags(descriptor.ControlFlags & ~ControlFlags.DiscretionaryAclAutoInherited);
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static RawSecurityDescriptor ReadDescriptor(FileSecurity security)
        => new(security.GetSecurityDescriptorBinaryForm(), 0);

    private static void VerifyAccess(FileSystemSecurity security)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var trusted = TrustedWriters(identity);
        VerifyOwnerAndDacl(security, trusted);
        if (AccessRules(security).Any(rule => Excessive(rule, trusted)))
            throw new UnauthorizedAccessException("Managed path grants write access to an untrusted principal.");
    }

    private static void VerifyOwnerAndDacl(FileSystemSecurity security, HashSet<SecurityIdentifier> trusted)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (owner is null || (!trusted.Contains(owner) && owner != TrustedInstaller) || descriptor.DiscretionaryAcl is null)
            throw new UnauthorizedAccessException("Managed path requires a trusted owner and an access policy.");
    }

    private static DirectorySecurity NewDirectory(bool appReadable)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in TrustedWriters(identity))
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, Children, PropagationFlags.None, AccessControlType.Allow));
        if (appReadable)
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.Read, Children, PropagationFlags.None, AccessControlType.Allow));
        return acl;
    }

    public static FileSecurity PrivateFile()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(true, false);
        foreach (var sid in TrustedWriters(identity))
            acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        return acl;
    }

    private static HashSet<SecurityIdentifier> TrustedWriters(WindowsIdentity identity) =>
        [identity.User ?? throw new UnauthorizedAccessException("The helper identity is unavailable."),
         new(WellKnownSidType.LocalSystemSid, null), new(WellKnownSidType.BuiltinAdministratorsSid, null)];

    private static IEnumerable<FileSystemAccessRule> AccessRules(FileSystemSecurity acl) =>
        acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();

    private static bool Excessive(FileSystemAccessRule rule, HashSet<SecurityIdentifier> trusted) =>
        rule.AccessControlType == AccessControlType.Allow && !trusted.Contains((SecurityIdentifier)rule.IdentityReference)
        && (SecurityIdentifier)rule.IdentityReference != TrustedInstaller
        && (rule.FileSystemRights & ~ReadOnly) != 0;
}
