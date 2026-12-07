using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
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
        File.WriteAllText(_paths.ConfigFile, "max_clients = 1");
        var file = new FileInfo(_paths.ConfigFile);
        var before = Permissions(file);
        Assert.All(file.GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>(),
            rule => Assert.True(rule.IsInherited));
        var original = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);
        string draft = Path.Combine(_paths.BaseDir, "draft.tmp");
        using (var candidate = ManagedFilePermissions.CreatePublicationFile(draft, original))
        {
            var actual = ManagedFilePermissions.ReadTrustedFileAccess(candidate, draft);
            Assert.True(ManagedFilePermissions.SameFileAccess(original, actual),
                $"Before: {original.GetSecurityDescriptorSddlForm(ManagedFilePermissions.PublicationSections)}\n" +
                $"After: {actual.GetSecurityDescriptorSddlForm(ManagedFilePermissions.PublicationSections)}");
        }
        string? replacementObservation = null;
        var store = Store((temp, path, backup) =>
        {
            var stagedPermissions = Permissions(new FileInfo(temp));
            Assert.Equal(before, stagedPermissions);
            var staged = ManagedFilePermissions.ReadTrustedFileAccess(temp);
            var stagedBytes = File.ReadAllBytes(temp);
            File.Replace(temp, path, backup);

            var live = new FileInfo(path);
            if (!live.Exists)
            {
                replacementObservation = "File.Replace returned without a published file.";
                return;
            }

            var observed = ManagedFilePermissions.ReadTrustedFileAccess(path);
            var observedPermissions = Permissions(live);
            var expectedDescriptor = new RawSecurityDescriptor(staged.GetSecurityDescriptorBinaryForm(), 0);
            var actualDescriptor = new RawSecurityDescriptor(observed.GetSecurityDescriptorBinaryForm(), 0);
            var principals = new Dictionary<SecurityIdentifier, int>();
            var encodings = new Dictionary<string, int>(StringComparer.Ordinal);
            var stagedAces = DescribeAces(expectedDescriptor.DiscretionaryAcl, principals, encodings);
            var publishedAces = DescribeAces(actualDescriptor.DiscretionaryAcl, principals, encodings);
            replacementObservation =
                $"Bytes match: {stagedBytes.AsSpan().SequenceEqual(File.ReadAllBytes(path))}; " +
                $"owner matches: {Equals(expectedDescriptor.Owner, actualDescriptor.Owner)}; " +
                $"primary group matches: {Equals(expectedDescriptor.Group, actualDescriptor.Group)}; " +
                $"control flags: {expectedDescriptor.ControlFlags} -> {actualDescriptor.ControlFlags}; " +
                $"ordered DACL matches: {stagedPermissions.OrderedAces == observedPermissions.OrderedAces}; " +
                $"protection matches: {stagedPermissions.Protected == observedPermissions.Protected}; " +
                $"DACL revision: {expectedDescriptor.DiscretionaryAcl?.Revision} -> {actualDescriptor.DiscretionaryAcl?.Revision}. " +
                $"ACE observation: [{stagedAces}] -> [{publishedAces}].";
        });

        var result = store.WriteConfigIfBaseMatches("max_clients = 2", Hash("max_clients = 1"));
        var nativeObservation = ObserveNativeStaging();
        Assert.True(result.Success, $"{result.Message} Replacement observation: {replacementObservation ?? "callback was not reached"} " +
            $"Native staging observation: {nativeObservation}");
        var published = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);
        Assert.True(ManagedFilePermissions.SameFileAccess(original, published),
            $"Before: {original.GetSecurityDescriptorSddlForm(ManagedFilePermissions.PublicationSections)}\n" +
            $"After: {published.GetSecurityDescriptorSddlForm(ManagedFilePermissions.PublicationSections)}");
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

    private static (bool Protected, string OrderedAces) Permissions(FileInfo file)
    {
        var security = file.GetAccessControl(AccessControlSections.Access);
        var raw = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl!;
        var entries = new byte[raw.BinaryLength];
        raw.GetBinaryForm(entries, 0);
        return (security.AreAccessRulesProtected, Convert.ToHexString(entries));
    }

    private static string DescribeAces(RawAcl? acl, Dictionary<SecurityIdentifier, int> principals,
        Dictionary<string, int> encodings)
    {
        if (acl is null) return "absent";
        var entries = new List<string>(acl.Count);
        foreach (GenericAce ace in acl)
        {
            var bytes = new byte[ace.BinaryLength];
            ace.GetBinaryForm(bytes, 0);
            var encoding = Convert.ToHexString(bytes);
            if (!encodings.TryGetValue(encoding, out int encodedId))
                encodings.Add(encoding, encodedId = encodings.Count + 1);
            var description = $"ace{encodedId}:{ace.AceType}/{ace.AceFlags}";
            if (ace is KnownAce known)
            {
                if (!principals.TryGetValue(known.SecurityIdentifier, out int principalId))
                    principals.Add(known.SecurityIdentifier, principalId = principals.Count + 1);
                description += $"/principal{principalId}/0x{known.AccessMask:X8}";
            }
            entries.Add(description);
        }
        return $"{acl.BinaryLength} bytes; {string.Join(", ", entries)}";
    }

    private string ObserveNativeStaging()
    {
        // Use the same parent and private archive as the application-backed replacement above.
        var live = Path.Combine(_paths.BaseDir, "native-staging-live.txt");
        var draft = Path.Combine(_paths.BaseDir, "native-staging-draft.tmp");
        var backup = Path.Combine(_paths.BackupsDir, "native-staging-original.bak");
        byte[] previousBytes = Encoding.UTF8.GetBytes("native staging original");
        byte[] candidateBytes = Encoding.UTF8.GetBytes("native staging candidate");
        try
        {
            ManagedFilePermissions.EnsurePrivateDirectory(_paths.BackupsDir);
            File.WriteAllBytes(live, previousBytes);
            var before = ManagedFilePermissions.ReadTrustedFileAccess(live);
            FileSecurity staged;
            using (var stream = ManagedFilePermissions.CreatePublicationFile(draft, original: null))
            {
                staged = ManagedFilePermissions.ReadTrustedFileAccess(stream, draft);
                stream.Write(candidateBytes);
                stream.Flush(flushToDisk: true);
            }

            var beforeDescriptor = new RawSecurityDescriptor(before.GetSecurityDescriptorBinaryForm(), 0);
            var stagedDescriptor = new RawSecurityDescriptor(staged.GetSecurityDescriptorBinaryForm(), 0);
            var flags = $"original flags: {beforeDescriptor.ControlFlags}; staged flags: {stagedDescriptor.ControlFlags}";
            if (!ManagedFilePermissions.SameFileAccess(before, staged))
                return $"staged access matches: False; {flags}; replacement skipped.";

            File.Replace(draft, live, backup);
            var published = ManagedFilePermissions.ReadTrustedFileAccess(live);
            var publishedDescriptor = new RawSecurityDescriptor(published.GetSecurityDescriptorBinaryForm(), 0);
            var principals = new Dictionary<SecurityIdentifier, int>();
            var encodings = new Dictionary<string, int>(StringComparer.Ordinal);
            var stagedAces = DescribeAces(stagedDescriptor.DiscretionaryAcl, principals, encodings);
            var publishedAces = DescribeAces(publishedDescriptor.DiscretionaryAcl, principals, encodings);
            return $"staged access matches: True; published access matches: {ManagedFilePermissions.SameFileAccess(staged, published)}; " +
                $"candidate bytes match: {candidateBytes.AsSpan().SequenceEqual(File.ReadAllBytes(live))}; " +
                $"displaced bytes match: {previousBytes.AsSpan().SequenceEqual(File.ReadAllBytes(backup))}; " +
                $"{flags}; published flags: {publishedDescriptor.ControlFlags}; [{stagedAces}] -> [{publishedAces}].";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"{ex.GetType().Name} (0x{ex.HResult:X8}).";
        }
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
