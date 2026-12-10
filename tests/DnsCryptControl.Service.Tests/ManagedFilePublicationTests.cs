using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.Tests;

public sealed class ManagedFilePublicationTests : IDisposable
{
    private readonly ProtectedPaths _paths = new(Path.Combine(Path.GetTempPath(), $"dcc-publish-{Guid.NewGuid():N}"));
    public ManagedFilePublicationTests() => ManagedFilePermissions.EnsureRoot(_paths.BaseDir);
    private FileSystemConfigStore Store(Action<string, string, string?> publish) => new(_paths, (_, _, _) => PlatformResult.Ok(), publish);
    private static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void A_racing_publication_preserves_the_displaced_edit_and_a_later_writer(bool rule, bool secondWriter)
    {
        string live = rule ? _paths.RuleFilePath(RuleFileKind.BlockedIps) : _paths.ConfigFile;
        const string original = "max_clients = 1";
        File.WriteAllText(live, original);
        var store = Store((temp, path, backup) =>
        {
            File.WriteAllText(path, "administrator edit");
            File.Replace(temp, path, backup);
            if (secondWriter) File.WriteAllText(path, "later edit");
        });
        var result = rule ? store.WriteRuleFile(RuleFileKind.BlockedIps, "192.0.2.1") :
            store.WriteConfigIfBaseMatches("max_clients = 2", Hash(original));
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal(secondWriter ? "later edit" : "administrator edit", File.ReadAllText(live));
        Assert.Contains(Directory.GetFiles(_paths.BackupsDir, "*.bak"), p => File.ReadAllText(p) == "administrator edit");
    }

    [Fact]
    public void A_new_file_that_appears_during_an_absent_target_publication_is_preserved()
    {
        var store = Store((temp, path, backup) =>
        {
            Assert.Null(backup);
            File.WriteAllText(path, "user created this");
            File.Move(temp, path, overwrite: false);
        });
        var result = store.WriteRuleFile(RuleFileKind.AllowedIps, "192.0.2.9");
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal("user created this", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.AllowedIps)));
    }

    [Fact]
    public void Existing_customized_access_applies_to_the_candidate_from_creation_and_archives_stay_private()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var self = identity.User!;
        var genericUsers = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var root = new DirectorySecurity();
        root.SetAccessRuleProtection(true, false);
        root.AddAccessRule(new FileSystemAccessRule(self, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(_paths.BaseDir).SetAccessControl(root);
        File.WriteAllText(_paths.ConfigFile, "max_clients = 1");
        var file = new FileInfo(_paths.ConfigFile);
        var explicitAcl = file.GetAccessControl();
        explicitAcl.SetAccessRuleProtection(true, true);
        explicitAcl.AddAccessRule(new FileSystemAccessRule(genericUsers, FileSystemRights.ReadAttributes, AccessControlType.Allow));
        file.SetAccessControl(explicitAcl);
        var before = Permissions(file);
        var store = Store((temp, path, backup) =>
        {
            Assert.Equal(before, Permissions(new FileInfo(temp)));
            File.Replace(temp, path, backup);
        });
        var result = store.WriteConfigIfBaseMatches("max_clients = 2", Hash("max_clients = 1"));
        Assert.True(result.Success, result.Message);
        Assert.Equal(before, Permissions(file));
        Assert.DoesNotContain(new DirectoryInfo(_paths.BaseDir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>(), a => Equals(a.IdentityReference, genericUsers) && a.AccessControlType == AccessControlType.Allow);
        var history = new FileInfo(Assert.Single(Directory.GetFiles(_paths.BackupsDir, "*.bak")));
        Assert.DoesNotContain(history.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
            a => Equals(a.IdentityReference, genericUsers) && a.AccessControlType == AccessControlType.Allow);
    }

    [Fact]
    public void Reading_trusted_file_security_includes_owner_and_primary_group()
    {
        File.WriteAllText(_paths.ConfigFile, "max_clients = 1");
        var original = new FileInfo(_paths.ConfigFile).GetAccessControl(
            AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access);
        var snapshot = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);

        var sidType = typeof(SecurityIdentifier);
        Assert.NotNull(original.GetOwner(sidType));
        Assert.NotNull(original.GetGroup(sidType));
        Assert.Equal(original.GetOwner(sidType), snapshot.GetOwner(sidType));
        Assert.Equal(original.GetGroup(sidType), snapshot.GetGroup(sidType));
    }

    [Fact]
    public void Inherited_access_stays_inherited_during_and_after_publication()
    {
        const string original = "max_clients = 1";
        const string candidate = "max_clients = 2";
        File.WriteAllText(_paths.ConfigFile, original);
        var file = new FileInfo(_paths.ConfigFile);
        var before = Permissions(file);
        Assert.All(file.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
            rule => Assert.True(rule.IsInherited));
        var originalAccess = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);
        WindowsFileIdentity incumbentIdentity;
        using (var incumbent = File.OpenRead(_paths.ConfigFile))
            incumbentIdentity = WindowsFileIdentity.VerifyLocalFile(incumbent.SafeFileHandle, _paths.ConfigFile);

        var result = new FileSystemConfigStore(_paths).WriteConfigIfBaseMatches(candidate, Hash(original));

        Assert.True(result.Success, result.Message);
        Assert.Equal(candidate, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(before, Permissions(file));
        Assert.True(ManagedFilePermissions.SameFileAccess(originalAccess,
            ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile)));
        var backup = Assert.Single(Directory.GetFiles(_paths.BackupsDir, "*.bak"));
        Assert.Equal(original, File.ReadAllText(backup));
        using var archive = File.OpenRead(backup);
        var archiveIdentity = WindowsFileIdentity.VerifyLocalFile(archive.SafeFileHandle, backup);
        Assert.NotEqual(incumbentIdentity.Index, archiveIdentity.Index); // verifies the recoverable rename path on this OS
    }

    [Fact]
    public void Existing_alternate_stream_is_preserved_in_the_live_file_and_backup()
    {
        const string original = "max_clients = 1";
        const string stream = ":publication-test";
        const string metadata = "existing metadata";
        var live = _paths.ConfigFile;
        File.WriteAllText(live, original);
        File.WriteAllText(live + stream, metadata);
        var file = new FileInfo(live);
        var access = file.GetAccessControl();
        access.SetAccessRuleProtection(true, true);
        file.SetAccessControl(access);

        var result = new FileSystemConfigStore(_paths).WriteConfigIfBaseMatches("max_clients = 2", Hash(original));

        Assert.True(result.Success, result.Message);
        Assert.Equal(metadata, File.ReadAllText(live + stream));
        var backup = Assert.Single(Directory.GetFiles(_paths.BackupsDir, "*.bak"));
        Assert.Equal(metadata, File.ReadAllText(backup + stream));
    }

    [Fact]
    public void Reopening_during_displacement_restores_original_bytes_and_ordered_access()
    {
        const string original = "max_clients = 1";
        var interrupted = InterruptPublicationAfterDisplacement(original);

        var read = new FileSystemConfigStore(_paths).ReadConfig();

        Assert.True(read.Success, read.Message);
        Assert.Equal(original, read.Value);
        Assert.Equal(original, File.ReadAllText(_paths.ConfigFile));
        Assert.True(ManagedFilePermissions.SameFileAccess(interrupted.Access,
            ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile)));
        Assert.Equal(original, File.ReadAllText(interrupted.Backup));
    }

    [Fact]
    public void Reopening_during_displacement_does_not_replace_a_later_admin_file()
    {
        const string original = "max_clients = 1";
        const string later = "max_clients = 3";
        var interrupted = InterruptPublicationAfterDisplacement(original);
        File.WriteAllText(_paths.ConfigFile, later);
        var live = new FileInfo(_paths.ConfigFile);
        var laterAccess = live.GetAccessControl();
        laterAccess.SetAccessRuleProtection(true, true);
        live.SetAccessControl(laterAccess);
        var before = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);

        _ = new FileSystemConfigStore(_paths).ReadConfig();

        Assert.Equal(later, File.ReadAllText(_paths.ConfigFile));
        Assert.True(ManagedFilePermissions.SameFileAccess(before, ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile)));
        Assert.Equal(original, File.ReadAllText(interrupted.Backup));
    }

    [Fact]
    public void Reopening_during_displacement_with_a_damaged_receipt_preserves_custody()
    {
        const string original = "max_clients = 1";
        var interrupted = InterruptPublicationAfterDisplacement(original);
        File.WriteAllText(interrupted.Marker, "invalid publication receipt");

        var read = new FileSystemConfigStore(_paths).ReadConfig();

        Assert.False(read.Success);
        Assert.False(File.Exists(_paths.ConfigFile));
        Assert.Equal(original, File.ReadAllText(interrupted.Held));
        Assert.Equal(original, File.ReadAllText(interrupted.Backup));
    }

    [Fact]
    public void Reopening_during_displacement_refuses_a_replaced_backup_even_with_matching_bytes()
    {
        const string original = "max_clients = 1";
        var interrupted = InterruptPublicationAfterDisplacement(original);
        File.Move(interrupted.Backup, interrupted.Backup + ".other", overwrite: false);
        WritePrivateFile(interrupted.Backup, original);

        var read = new FileSystemConfigStore(_paths).ReadConfig();

        Assert.False(read.Success);
        Assert.False(File.Exists(_paths.ConfigFile));
        Assert.Equal(original, File.ReadAllText(interrupted.Held));
        Assert.Equal(original, File.ReadAllText(interrupted.Backup));
        Assert.True(File.Exists(interrupted.Marker));
    }

    private (string Marker, string Held, string Backup, FileSecurity Access) InterruptPublicationAfterDisplacement(string original)
    {
        const string candidate = "max_clients = 2";
        string live = _paths.ConfigFile;
        File.WriteAllText(live, original);
        var access = ManagedFilePermissions.ReadTrustedFileAccess(live);
        var publication = ManagedPublicationId.New();
        string stage = $"{live}.{publication.Id:N}.tmp";
        string marker = stage + ".publish";
        string held = stage + ".displaced";
        string backup = ManagedFilePublication.ArchivePath(_paths, live, publication);
        ManagedFilePermissions.EnsurePrivateDirectory(_paths.BackupsDir);
        WritePrivateFile(backup, original);
        using (var candidateStream = ManagedFilePermissions.CreatePublicationFile(stage, access))
        {
            Assert.True(ManagedFilePermissions.SameFileAccess(access, ManagedFilePermissions.ReadTrustedFileAccess(candidateStream, stage)));
            candidateStream.Write(Encoding.UTF8.GetBytes(candidate));
            candidateStream.Flush(flushToDisk: true);
        }

        string backupRelative = Path.GetRelativePath(_paths.BaseDir, backup);
        WindowsFileIdentity archiveIdentity;
        using (var backupStream = File.OpenRead(backup))
            archiveIdentity = WindowsFileIdentity.VerifyLocalFile(backupStream.SafeFileHandle, backup);
        WritePrivateFile(marker, $"{Hash(original)}\n{Hash(candidate)}\n{AccessHash(access)}\n{backupRelative}\n" +
            $"{archiveIdentity.Volume:X8}:{archiveIdentity.Index:X16}\n");
        File.Move(live, held, overwrite: false);
        return (marker, held, backup, access);
    }

    private static void WritePrivateFile(string path, string content)
    {
        using var output = new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096,
            FileOptions.WriteThrough, ManagedFilePermissions.PrivateFile());
        output.Write(Encoding.UTF8.GetBytes(content));
        output.Flush(flushToDisk: true);
    }

    private static string AccessHash(FileSecurity access)
    {
        var descriptor = new RawSecurityDescriptor(access.GetSecurityDescriptorBinaryForm(), 0);
        descriptor.SetFlags(descriptor.ControlFlags & ~ControlFlags.DiscretionaryAclAutoInherited);
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    [Fact]
    public void Rollback_restores_original_bytes_and_keeps_current_trusted_file_security()
    {
        const string original = "max_clients = 1";
        const string candidate = "max_clients = 2";
        File.WriteAllText(_paths.ConfigFile, original);
        var journal = new ManagedFileTransaction(_paths);
        Assert.True(journal.BeginApply(Guid.NewGuid(), Hash(candidate), wasRunning: true).Success);
        Assert.True(journal.PrepareWrite(null, Encoding.UTF8.GetBytes(candidate)).Success);
        File.WriteAllText(_paths.ConfigFile, candidate);
        Assert.True(journal.FinishWrite(null, true).Success);

        var config = new FileInfo(_paths.ConfigFile);
        var access = config.GetAccessControl(AccessControlSections.Access);
        access.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAttributes, AccessControlType.Allow));
        config.SetAccessControl(access);
        var before = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);

        var restored = new ManagedFileTransaction(_paths).Restore();

        Assert.True(restored.Success, restored.Message);
        Assert.Equal(original, File.ReadAllText(_paths.ConfigFile));
        Assert.True(ManagedFilePermissions.SameFileAccess(before, ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile)));
    }

    [Fact]
    public void Rollback_reopens_after_displacement_and_keeps_the_displaced_candidate_until_completion()
    {
        const string original = "max_clients = 1";
        const string candidate = "max_clients = 2";
        string live = _paths.ConfigFile;
        var operation = Guid.NewGuid();
        File.WriteAllText(live, original);
        var journal = new ManagedFileTransaction(_paths);
        Assert.True(journal.BeginApply(operation, Hash(candidate), wasRunning: true).Success);
        Assert.True(journal.PrepareWrite(null, Encoding.UTF8.GetBytes(candidate)).Success);
        File.WriteAllText(live, candidate);
        Assert.True(journal.FinishWrite(null, true).Success);

        var storage = new ManagedTransactionStorage(_paths);
        var document = storage.Load();
        document.Status = document.Status with { Phase = ManagedTransactionPhase.Restoring };
        storage.Save(document);

        var access = ManagedFilePermissions.ReadTrustedFileAccess(live);
        string stage = $"{live}.{operation:N}.restore.tmp";
        string marker = stage + ".publish";
        string backup = Path.Combine(_paths.StateDir, "managed-apply", $"config.original.{operation:N}.displaced");
        WritePrivateFile(backup, candidate);
        WindowsFileIdentity archiveIdentity;
        using (var backupStream = File.OpenRead(backup))
            archiveIdentity = WindowsFileIdentity.VerifyLocalFile(backupStream.SafeFileHandle, backup);
        using (var restoredStream = ManagedFilePermissions.CreatePublicationFile(stage, access))
        {
            restoredStream.Write(Encoding.UTF8.GetBytes(original));
            restoredStream.Flush(flushToDisk: true);
        }
        string backupRelative = Path.GetRelativePath(_paths.BaseDir, backup);
        WritePrivateFile(marker, $"{Hash(candidate)}\n{Hash(original)}\n{AccessHash(access)}\n{backupRelative}\n" +
            $"{archiveIdentity.Volume:X8}:{archiveIdentity.Index:X16}\n");
        File.Move(live, stage + ".displaced", overwrite: false);

        var reopened = new ManagedFileTransaction(_paths);
        var restored = reopened.Restore();

        Assert.True(restored.Success, restored.Message);
        Assert.Equal(original, File.ReadAllText(live));
        Assert.True(ManagedFilePermissions.SameFileAccess(access, ManagedFilePermissions.ReadTrustedFileAccess(live)));
        Assert.Equal(candidate, File.ReadAllText(backup));
        Assert.True(reopened.Complete(operation, ManagedTransactionPhase.Restored).Success);
        Assert.False(File.Exists(backup));
    }

    private static (bool Protected, string OrderedAces) Permissions(FileInfo file)
    {
        var security = file.GetAccessControl(AccessControlSections.Access);
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl!;
        var entries = new byte[raw.BinaryLength];
        raw.GetBinaryForm(entries, 0);
        return (security.AreAccessRulesProtected, Convert.ToHexString(entries));
    }

    [Fact]
    public void Reopening_after_replacement_but_before_acknowledgement_checks_the_actual_displaced_version()
    {
        var live = _paths.RuleFilePath(RuleFileKind.AllowedNames);
        File.WriteAllText(live, "original");
        var store = Store((temp, path, backup) =>
        {
            File.WriteAllText(path, "displaced admin version");
            File.Replace(temp, path, backup);
            throw new SimulatedInterruption();
        });
        Assert.Throws<SimulatedInterruption>(() => store.WriteRuleFile(RuleFileKind.AllowedNames, "candidate"));
        Assert.Equal("candidate", File.ReadAllText(live));
        var journal = new ManagedFileTransaction(_paths);
        Assert.Equal(PlatformErrorKind.Conflict, journal.ReconcileStaged().Error);
        Assert.Equal("displaced admin version", File.ReadAllText(live));
        var archive = Assert.Single(Directory.GetFiles(_paths.BackupsDir, "*.bak"));
        Assert.Equal("displaced admin version", File.ReadAllText(archive));
    }

    [Fact]
    public void Existing_root_with_a_write_grant_keeps_only_the_reads_that_were_originally_allowed()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var root = new DirectorySecurity();
        root.SetAccessRuleProtection(true, false);
        const InheritanceFlags children = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        root.AddAccessRule(new FileSystemAccessRule(identity.User!, FileSystemRights.FullControl, children, PropagationFlags.None, AccessControlType.Allow));
        root.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Write | FileSystemRights.ReadAttributes, children, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(_paths.BaseDir).SetAccessControl(root);
        Assert.True(new FileSystemConfigStore(_paths).WriteConfig("max_clients = 1").Success);
        var remaining = new DirectoryInfo(_paths.BaseDir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().Single(r => Equals(users, r.IdentityReference)).FileSystemRights;
        Assert.Equal(FileSystemRights.ReadAttributes, remaining & ~FileSystemRights.Synchronize);
    }

    private sealed class SimulatedInterruption : Exception;

    public void Dispose()
    {
        Directory.Delete(_paths.BaseDir, true);
        GC.SuppressFinalize(this);
    }
}
