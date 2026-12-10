using System.Text;
using System.Security.AccessControl;
using System.Security.Principal;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.Tests;

public sealed class ManagedFileTransactionTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"dcc-managed-{Guid.NewGuid():N}");
    private readonly ProtectedPaths _paths;
    private readonly Guid _id = Guid.NewGuid();
    private static readonly string Digest = new('a', 64);

    public ManagedFileTransactionTests()
    {
        ManagedFilePermissions.EnsureRoot(_directory);
        _paths = new ProtectedPaths(_directory);
    }

    private ManagedFileTransaction Reopen() => new(_paths);

    private void Write(ManagedFileTransaction journal, RuleFileKind? kind, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        Assert.True(journal.PrepareWrite(kind, bytes).Success);
        File.WriteAllBytes(kind is null ? _paths.ConfigFile : _paths.RuleFilePath(kind.Value), bytes);
        Assert.True(journal.FinishWrite(kind, true).Success);
    }

    [Fact]
    public void Restore_replays_original_bytes_absence_and_terminal_result_across_restarts()
    {
        byte[] original = [0xef, 0xbb, 0xbf, 35, 13, 10];
        var rule = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        File.WriteAllBytes(rule, original);
        Write(Reopen(), RuleFileKind.BlockedNames, "first");
        Write(Reopen(), RuleFileKind.BlockedNames, "second");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "candidate config");
        Assert.True(Reopen().MarkRestarting(_id).Success);
        Assert.True(Reopen().Restore().Success);
        Assert.True(Reopen().Restore().Success);
        Assert.Equal(original, File.ReadAllBytes(rule));
        Assert.False(File.Exists(_paths.ConfigFile));
        Assert.Equal(ManagedTransactionPhase.Restoring, Reopen().Inspect().Value!.Phase);
        Assert.True(Reopen().Complete(_id, ManagedTransactionPhase.Restored).Success);
        Write(Reopen(), RuleFileKind.Cloaking, "another draft");
        Assert.Equal(ManagedTransactionPhase.Restored, Reopen().Find(_id).Value!.Phase);
        Assert.Equal(_id, Reopen().LatestResult().Value!.OperationId);
        Assert.Equal(Digest, Reopen().Find(_id).Value!.RequestDigest);
        Assert.Equal(ManagedTransactionPhase.Staged, Reopen().Inspect().Value!.Phase);
    }

    [Fact]
    public void Restore_checks_all_files_before_modifying_one_and_preserves_admin_edits()
    {
        Write(Reopen(), RuleFileKind.BlockedNames, "candidate");
        Write(Reopen(), RuleFileKind.AllowedNames, "candidate 2");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.AllowedNames), "newer user edit");
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().Restore().Error);
        Assert.Equal("candidate", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames)));
        Assert.Equal("newer user edit", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.AllowedNames)));
    }

    [Fact]
    public void Restore_retains_displaced_bytes_until_the_journal_records_completion()
    {
        File.WriteAllText(_paths.ConfigFile, "working config");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "draft config");

        Assert.True(Reopen().Restore().Success);
        var archive = Assert.Single(Directory.GetFiles(Path.Combine(_paths.StateDir, "managed-apply"), "*.displaced"));
        Assert.Equal("draft config", File.ReadAllText(archive));
        Assert.Equal("working config", File.ReadAllText(_paths.ConfigFile));

        Assert.True(Reopen().Restore().Success);
        Assert.True(Reopen().Complete(_id, ManagedTransactionPhase.Restored).Success);
        Assert.False(File.Exists(archive));
    }

    [Fact]
    public void Restore_keeps_unrecognized_displaced_data_for_review_after_restart()
    {
        File.WriteAllText(_paths.ConfigFile, "working config");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "draft config");
        Assert.True(Reopen().Restore().Success);
        var archive = Assert.Single(Directory.GetFiles(Path.Combine(_paths.StateDir, "managed-apply"), "*.displaced"));

        // Exercise reopening a recovery directory with unexpected persisted data.
        File.WriteAllText(archive, "unrecognized displaced config");
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().Restore().Error);
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().Complete(_id, ManagedTransactionPhase.Restored).Error);
        Assert.Equal(ManagedTransactionPhase.Restoring, Reopen().Inspect().Value!.Phase);
        Assert.Equal("working config", File.ReadAllText(_paths.ConfigFile));
        Assert.Equal("unrecognized displaced config", File.ReadAllText(archive));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Boot_reconciles_an_interrupted_write_and_keeps_the_users_draft(bool replacementHappened)
    {
        var rule = _paths.RuleFilePath(RuleFileKind.Forwarding);
        File.WriteAllText(rule, "original");
        Assert.True(Reopen().PrepareWrite(RuleFileKind.Forwarding, "candidate"u8.ToArray()).Success);
        if (replacementHappened) File.WriteAllText(rule, "candidate");
        Assert.True(Reopen().ReconcileStaged().Success);
        Assert.Equal(replacementHappened ? "candidate" : "original", File.ReadAllText(rule));
        Assert.True(Reopen().CheckCandidates().Success);
    }

    [Fact]
    public void An_admin_edit_between_prepare_and_publish_is_preserved()
    {
        string target = _paths.RuleFilePath(RuleFileKind.Cloaking);
        File.WriteAllText(target, "old");
        Assert.True(Reopen().PrepareWrite(RuleFileKind.Cloaking, "submitted"u8.ToArray()).Success);
        File.WriteAllText(target, "administrator");
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().VerifyBeforePublish(RuleFileKind.Cloaking).Error);
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().FinishWrite(RuleFileKind.Cloaking, false).Error);
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().ReconcileStaged().Error);
        Assert.Equal("administrator", File.ReadAllText(target));
    }

    [Fact]
    public void A_failed_second_publication_keeps_the_previous_candidate_and_first_original()
    {
        var path = _paths.RuleFilePath(RuleFileKind.BlockedIps);
        File.WriteAllText(path, "original");
        Write(Reopen(), RuleFileKind.BlockedIps, "candidate 1");
        Assert.True(Reopen().PrepareWrite(RuleFileKind.BlockedIps, "candidate 2"u8.ToArray()).Success);
        Assert.True(Reopen().FinishWrite(RuleFileKind.BlockedIps, false).Success);
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Assert.True(Reopen().Restore().Success);
        Assert.Equal("original", File.ReadAllText(path));
    }

    [Fact]
    public void A_failed_mid_restore_resumes_after_reopen_without_losing_the_first_restored_file()
    {
        var first = _paths.RuleFilePath(RuleFileKind.Forwarding);
        var second = _paths.ConfigFile;
        File.WriteAllText(first, "original rule");
        File.WriteAllText(second, "original config");
        Write(Reopen(), RuleFileKind.Forwarding, "new rule");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "new config");
        Assert.True(Reopen().MarkRestarting(_id).Success);
        using (File.Open(second, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.False(Reopen().Restore().Success);
            Assert.Equal(ManagedTransactionPhase.Restoring, Reopen().Inspect().Value!.Phase);
            Assert.Equal("original rule", File.ReadAllText(first));
            Assert.Equal("new config", File.ReadAllText(second));
        }
        Assert.True(Reopen().Restore().Success);
        Assert.True(Reopen().Complete(_id, ManagedTransactionPhase.Restored).Success);
        Assert.Equal("original config", File.ReadAllText(second));
    }

    [Fact]
    public void Damaged_original_blocks_recovery_before_changing_either_live_file()
    {
        var rule = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        File.WriteAllText(rule, "working rule");
        File.WriteAllText(_paths.ConfigFile, "working config");
        Write(Reopen(), RuleFileKind.BlockedNames, "new rule");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "new config");
        File.WriteAllText(Path.Combine(_paths.StateDir, "managed-apply", "config.original"), "corrupt");
        Assert.False(Reopen().Restore().Success);
        Assert.Equal("new rule", File.ReadAllText(rule));
        Assert.Equal("new config", File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void Corrupt_metadata_is_never_treated_as_an_empty_journal()
    {
        Write(Reopen(), RuleFileKind.BlockedNames, "keep me");
        File.WriteAllText(Path.Combine(_paths.StateDir, "managed-apply", "journal.json"), "{}");
        Assert.False(Reopen().Inspect().Success);
        Assert.False(Reopen().BeginApply(_id, Digest, false).Success);
        Assert.Equal("keep me", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Next_explicit_request_retires_only_divergent_staged_files_and_reports_conflict_once(bool requestIsWrite)
    {
        var changed = _paths.RuleFilePath(RuleFileKind.Cloaking);
        var unchanged = _paths.RuleFilePath(RuleFileKind.Forwarding);
        File.WriteAllText(changed, "stale baseline");
        File.WriteAllText(unchanged, "keep this baseline");
        Write(Reopen(), RuleFileKind.Cloaking, "first draft");
        Write(Reopen(), RuleFileKind.Forwarding, "second draft");
        File.WriteAllText(changed, "admin edit");
        var first = requestIsWrite
            ? Reopen().PrepareWrite(RuleFileKind.Cloaking, "fresh draft"u8.ToArray())
            : Reopen().BeginApply(_id, Digest, true);
        Assert.Equal(PlatformErrorKind.Conflict, first.Error);
        Assert.Equal("admin edit", File.ReadAllText(changed));
        Assert.Equal("second draft", File.ReadAllText(unchanged));
        Write(Reopen(), RuleFileKind.Cloaking, "reviewed fresh draft");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Assert.True(Reopen().Restore().Success);
        Assert.Equal("admin edit", File.ReadAllText(changed));
        Assert.Equal("keep this baseline", File.ReadAllText(unchanged));
    }

    [Fact]
    public void Terminal_replay_remembers_identity_and_deliberate_stop_and_blocks_stale_operations()
    {
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Assert.False(Reopen().Complete(_id, ManagedTransactionPhase.Applied).Success);
        Assert.True(Reopen().MarkRestarting(_id).Success);
        Assert.True(Reopen().RecordStop().Success);
        Assert.False(Reopen().PrepareWrite(RuleFileKind.Forwarding, "new"u8.ToArray()).Success);
        Assert.False(Reopen().Complete(Guid.NewGuid(), ManagedTransactionPhase.Applied).Success);
        Assert.False(Reopen().Complete(_id, ManagedTransactionPhase.Applied).Success);
        Assert.True(Reopen().Restore().Success);
        Assert.True(Reopen().Complete(_id, ManagedTransactionPhase.Restored).Success);
        var restored = Reopen().Find(_id).Value!;
        Assert.Equal(ManagedTransactionPhase.Restored, restored.Phase);
        Assert.True(restored.StopRequested);
        Assert.True(restored.WasRunning);
        Assert.False(Reopen().BeginApply(_id, new string('b', 64), false).Success);
        Assert.Equal(ManagedTransactionPhase.None, Reopen().Find(Guid.NewGuid()).Value!.Phase);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void Terminal_response_replays_the_hash_at_completion_after_later_edits(bool restore, bool unverified)
    {
        File.WriteAllText(_paths.ConfigFile, "original");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "candidate");
        Assert.True(Reopen().MarkRestarting(_id).Success);
        if (restore) Assert.True(Reopen().Restore().Success);
        var outcome = unverified ? ManagedTransactionPhase.RestoredUnverified :
            restore ? ManagedTransactionPhase.Restored : ManagedTransactionPhase.Applied;
        Assert.True(Reopen().Complete(_id, outcome).Success);
        File.WriteAllText(_paths.ConfigFile, "later administrator edit");
        Write(Reopen(), RuleFileKind.Cloaking, "draft");
        string expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            Encoding.UTF8.GetBytes(restore ? "original" : "candidate"))).ToLowerInvariant();
        Assert.Equal(expected, Reopen().Find(_id).Value!.ResultBaseSha256);
        Assert.Equal(outcome, Reopen().Find(_id).Value!.Phase);
    }

    [Fact]
    public void Original_TOML_is_read_from_verified_snapshot_and_decodes_the_BOM()
    {
        var missing = Reopen().ReadOriginalConfig();
        Assert.True(missing.Success);
        Assert.Null(missing.Value);
        File.WriteAllText(_paths.ConfigFile, "original", new UTF8Encoding(true));
        Assert.Equal("original", Reopen().ReadOriginalConfig().Value);
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "candidate");
        Assert.Equal("original", Reopen().ReadOriginalConfig().Value);
        File.WriteAllText(Path.Combine(_paths.StateDir, "managed-apply", "config.original"), "bad");
        Assert.False(Reopen().ReadOriginalConfig().Success);
    }

    [Fact]
    public void Historic_snapshots_and_metadata_are_private_and_restoration_preserves_live_DACL()
    {
        File.WriteAllText(_paths.ConfigFile, "working config");
        var config = new FileInfo(_paths.ConfigFile);
        var oldAcl = AccessPolicy(config);
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        Write(Reopen(), null, "new config");
        using var identity = WindowsIdentity.GetCurrent();
        var permitted = new[] { identity.User!.Value, "S-1-5-18", "S-1-5-32-544" };
        foreach (string file in Directory.GetFiles(Path.Combine(_paths.StateDir, "managed-apply")))
        {
            var acl = new FileInfo(file).GetAccessControl();
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
            Assert.NotEmpty(rules);
            Assert.All(rules.Where(r => r.AccessControlType == AccessControlType.Allow),
                r => Assert.Contains(r.IdentityReference.Value, permitted));
        }
        Assert.True(Reopen().Restore().Success);
        Assert.Equal(oldAcl, AccessPolicy(config));

        static string AccessPolicy(FileInfo file)
        {
            var access = file.GetAccessControl(AccessControlSections.Access);
            var descriptor = new RawSecurityDescriptor(access.GetSecurityDescriptorBinaryForm(), 0);
            // Windows can stamp the completed-inheritance marker during replacement.
            // Compare the ACEs and every other flag, including inheritance protection.
            descriptor.SetFlags(descriptor.ControlFlags & ~ControlFlags.DiscretionaryAclAutoInherited);
            return descriptor.GetSddlForm(AccessControlSections.Access);
        }
    }

    [Fact]
    public void A_crash_immediately_after_begin_still_protects_the_exact_prior_config()
    {
        File.WriteAllText(_paths.ConfigFile, "original");
        string basis = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData("original"u8)).ToLowerInvariant();
        Assert.True(Reopen().BeginApply(_id, Digest, true, basis).Success);
        File.WriteAllText(_paths.ConfigFile, "unrelated newer config");
        Assert.Equal("original", Reopen().ReadOriginalConfig().Value);
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().CheckCandidates().Error);
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().Restore().Error);
        Assert.Equal("unrelated newer config", File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void A_failed_base_hash_check_never_claims_the_operation()
    {
        File.WriteAllText(_paths.ConfigFile, "latest");
        Assert.Equal(PlatformErrorKind.Conflict, Reopen().BeginApply(_id, Digest, true, new string('0', 64)).Error);
        Assert.Equal(ManagedTransactionPhase.None, Reopen().Inspect().Value!.Phase);
        Assert.Equal(ManagedTransactionPhase.None, Reopen().Find(_id).Value!.Phase);
    }

    [Fact]
    public void A_pending_record_missing_its_TOML_identity_fails_closed()
    {
        File.WriteAllText(_paths.ConfigFile, "original");
        Assert.True(Reopen().BeginApply(_id, Digest, true).Success);
        string manifest = Path.Combine(_paths.StateDir, "managed-apply", "journal.json");
        var document = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(manifest))!;
        document["files"] = new System.Text.Json.Nodes.JsonArray();
        File.WriteAllText(manifest, document.ToJsonString());
        Assert.False(Reopen().ReadOriginalConfig().Success);
        Assert.False(Reopen().Restore().Success);
        Assert.Equal("original", File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void Existing_reparse_ancestor_never_receives_a_snapshot_or_manifest()
    {
        var other = Directory.CreateDirectory(Path.Combine(_directory, "outside")).FullName;
        // NTFS junctions work without the symbolic-link privilege. Both names are fixed test
        // literals relative to our private temporary directory; no user input enters cmd.
        var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            WorkingDirectory = _directory, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string arg in new[] { "/d", "/c", "mklink", "/j", "state", "outside" })
            start.ArgumentList.Add(arg);
        using var process = System.Diagnostics.Process.Start(start)!;
        Assert.True(process.WaitForExit(5000));
        Assert.Equal(0, process.ExitCode);
        try
        {
            Assert.False(Reopen().BeginApply(_id, Digest, false).Success);
            Assert.False(Reopen().PrepareWrite(RuleFileKind.AllowedIps, "rule"u8.ToArray()).Success);
            Assert.Empty(Directory.GetFileSystemEntries(other));
        }
        finally { Directory.Delete(_paths.StateDir); }
    }

    public void Dispose()
    {
        Directory.Delete(_directory, recursive: true);
        GC.SuppressFinalize(this);
    }
}
