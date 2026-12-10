using System.Net;
using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Platform;
using DnsCryptControl.Service;
using DnsCryptControl.Service.Windows;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public sealed class ManagedConfigApplyTests : IDisposable
{
    private readonly ProtectedPaths _paths = new(Directory.CreateTempSubdirectory().FullName);
    private readonly Proxy _proxy = new();
    private const string Prior = "# previous\r\ncache = true\r\n";
    private const string Candidate = "cache = false\n";
    private readonly Guid _id = Guid.NewGuid();
    private readonly string _sha;

    public ManagedConfigApplyTests()
    {
        ManagedFilePermissions.EnsureRoot(_paths.BaseDir);
        File.WriteAllText(_paths.ConfigFile, Prior, new UTF8Encoding(true));
        _sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_paths.ConfigFile)));
    }
    public void Dispose() => Directory.Delete(_paths.BaseDir, recursive: true);

    private sealed class Policy : IConfigWritePolicy
    {
        public Func<string, PlatformResult> Evaluate { get; init; } = _ => PlatformResult.Ok();
        public PlatformResult Check(string candidateTomlText) => Evaluate(candidateTomlText);
    }

    private sealed class Proxy : IProxyServiceController
    {
        public ProxyServiceState State { get; set; } = ProxyServiceState.Running;
        public int Restarts { get; private set; }
        public int Stops { get; private set; }
        public Func<PlatformResult>? OnRestart { get; set; }
        public PlatformResult Restart()
        {
            Restarts++;
            State = ProxyServiceState.Running;
            return OnRestart?.Invoke() ?? PlatformResult.Ok();
        }
        public PlatformResult Stop() { Stops++; State = ProxyServiceState.Stopped; return PlatformResult.Ok(); }
        public PlatformResult<ProxyServiceState> GetState() => PlatformResult<ProxyServiceState>.Ok(State);
        public PlatformResult Start() => throw new NotSupportedException();
        public PlatformResult Install() => throw new NotSupportedException();
        public PlatformResult Uninstall() => throw new NotSupportedException();
    }

    private FileSystemConfigStore.ApplyCoordinator Coordinator(Func<string, ProxyReadinessState> readiness, bool protection = false, Policy? policy = null) =>
        new(new FileSystemConfigStore(_paths, (_, _, _) => throw new InvalidOperationException("unexpected regex")),
            _proxy, policy ?? new Policy(), () => protection, readiness);

    [Fact]
    public void RestoringDisabledConfig_discardsAttributionFromTheRejectedCandidate()
    {
        using var watcher = new DnsAttributionWatcher(NullLogger<DnsAttributionWatcher>.Instance,
            startEtw: false, captureEnabled: false);
        var store = new FileSystemConfigStore(_paths);
        store.ObserveQueryCapture(watcher.SetCaptureEnabled);
        var coordinator = new FileSystemConfigStore.ApplyCoordinator(store, _proxy, new Policy(),
            () => false, _ => ProxyReadinessState.Ready);
        _proxy.OnRestart = () =>
        {
            if (_proxy.Restarts == 1)
            {
                watcher.GetSince(0);
                watcher.HandleQueryEvent(4242, "rejected.example");
                Assert.Single(watcher.GetSince(0).Records);
                return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "candidate rejected");
            }

            Assert.False(watcher.IsSessionRequested);
            Assert.Empty(watcher.GetSince(0).Records);
            return PlatformResult.Ok();
        };

        Assert.Equal(ConfigApplyState.Restored,
            coordinator.Apply(_id, _sha, "[query_log]\nfile = 'query.log'\n").State);
        Assert.Equal(Prior, File.ReadAllText(_paths.ConfigFile));
        Assert.False(watcher.IsSessionRequested);
    }

    [Fact]
    public void Strict_preset_recovers_when_the_acknowledged_journal_cannot_be_read_before_restart()
    {
        const string strictCandidate = "cache = false\neasy_crypt_mode = 'require_xwing'\n";
        byte[] original = File.ReadAllBytes(_paths.ConfigFile);
        var journal = Path.Combine(_paths.StateDir, "managed-apply", "journal.json");
        var store = new FileSystemConfigStore(_paths);
        var coordinator = new FileSystemConfigStore.ApplyCoordinator(store, _proxy, new Policy(),
            () => true, _ => ProxyReadinessState.Ready);
        FileStream? blockedJournal = null;
        store.ObserveQueryCapture(_ =>
        {
            if (File.ReadAllText(_paths.ConfigFile) == strictCandidate)
                blockedJournal = File.Open(journal, FileMode.Open, FileAccess.Read, FileShare.None);
        });

        try
        {
            var result = coordinator.ApplyEasyCrypt(_id, _sha, strictCandidate);
            Assert.NotNull(blockedJournal);
            Assert.Equal(ConfigApplyState.RecoveryRequired, result.State);
            Assert.Equal(strictCandidate, File.ReadAllText(_paths.ConfigFile));
            Assert.Equal(0, _proxy.Restarts);
            Assert.Equal(ProxyServiceState.Running, _proxy.State);
        }
        finally
        {
            blockedJournal?.Dispose();
        }

        Assert.Equal(ConfigApplyState.Restored, coordinator.Restore(_id).State);
        Assert.Equal(ConfigApplyState.Restored, coordinator.GetResult(_id).State);
        Assert.Equal(original, File.ReadAllBytes(_paths.ConfigFile));
        Assert.Equal(1, _proxy.Restarts);
    }

    [Fact]
    public void Ready_candidate_is_applied_once_and_lost_reply_can_be_looked_up_after_helper_restart()
    {
        var coordinator = Coordinator(text => text == Candidate ? ProxyReadinessState.Ready : ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.Applied, coordinator.Apply(_id, _sha, Candidate).State);
        var afterCrash = Coordinator(_ => throw new InvalidOperationException("terminal result must be read from disk"));
        Assert.Equal(ConfigApplyState.Applied, afterCrash.GetResult(_id).State);
        Assert.Equal(_id, afterCrash.GetLatestResult().OperationId);
        var acceptedSha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Candidate))).ToLowerInvariant();
        File.WriteAllText(_paths.ConfigFile, "# unrelated later edit\n");
        Assert.Equal(acceptedSha, afterCrash.GetResult(_id).BaseSha256);
        Assert.Equal(ConfigApplyState.Applied, afterCrash.Apply(_id, _sha, Candidate).State);
        Assert.Equal(ConfigApplyState.Conflict, afterCrash.Apply(_id, _sha, "cache=true").State);
        Assert.Equal(1, _proxy.Restarts);
    }

    [Theory]
    [InlineData(true, false, 2)]
    [InlineData(false, true, 2)]
    [InlineData(false, false, 1)]
    public void Definite_stopped_candidate_restores_exact_bytes_and_previous_running_intent(bool wasRunning, bool protectedNow, int restarts)
    {
        var original = File.ReadAllBytes(_paths.ConfigFile);
        _proxy.State = wasRunning ? ProxyServiceState.Running : ProxyServiceState.Stopped;
        var coordinator = Coordinator(text =>
        {
            if (text != Candidate) return ProxyReadinessState.Ready;
            _proxy.State = ProxyServiceState.Stopped;
            return ProxyReadinessState.Stopped;
        }, protectedNow);
        Assert.Equal(ConfigApplyState.Restored, coordinator.Apply(_id, _sha, Candidate).State);
        Assert.Equal(original, File.ReadAllBytes(_paths.ConfigFile));
        Assert.Equal(restarts, _proxy.Restarts);
        Assert.Equal(ConfigApplyState.Restored, coordinator.GetResult(_id).State);
    }

    [Fact]
    public void Unknown_after_restart_remains_pending_and_controlled_boot_rechecks_the_candidate()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        Assert.Equal(Candidate, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(_id, coordinator.GetLatestResult().OperationId);
        Assert.Equal(1, _proxy.Restarts);
        var resumed = Coordinator(_ => ProxyReadinessState.Ready);
        var reconciliation = resumed.ReconcileAtStartup(false);
        Assert.True(reconciliation.Success && reconciliation.Value);
        Assert.Equal(ConfigApplyState.Applied, resumed.GetResult(_id).State);
        Assert.Equal(2, _proxy.Restarts);
    }

    [Fact]
    public void Later_admin_config_edit_is_never_overwritten_on_recovery()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        File.WriteAllText(_paths.ConfigFile, "# later admin edit\n");
        var outcome = Coordinator(_ => ProxyReadinessState.Ready).ReconcileAtStartup(false);
        Assert.False(outcome.Success);
        Assert.Equal("# later admin edit\n", File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(1, _proxy.Restarts);
    }

    [Fact]
    public void Ordinary_launch_cannot_unwire_or_start_a_pending_candidate_but_emergency_stop_still_works()
    {
        const string wired = "[blocked_names]\nblocked_names_file='blocked-names.txt'\n";
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames), "regex: `ok`\n");
        var check = PlatformResult.Ok();
        var store = new FileSystemConfigStore(_paths, (_, _, _) => check);
        var coordinator = new FileSystemConfigStore.ApplyCoordinator(store, _proxy, new Policy(),
            () => false, _ => ProxyReadinessState.Unknown);
        _proxy.OnRestart = () => store.LaunchWithNameListRecovery(() => PlatformResult.Ok());
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, wired).State);

        // A normal start/restart uses this same launch gate outside the transaction callback.
        check = PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "Blocked names, line 1: rejected");
        var launches = 0;
        var result = store.LaunchWithNameListRecovery(() => { launches++; return PlatformResult.Ok(); });
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal(0, launches);
        Assert.Equal(wired, File.ReadAllText(_paths.ConfigFile));
        Assert.True(store.WithRecordedStop(_proxy.Stop).Success);
        Assert.Equal(ConfigApplyState.Restored, coordinator.Restore(_id).State);
        Assert.Equal(ProxyServiceState.Stopped, _proxy.State);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(true)]
    public void Boot_does_not_restart_a_pending_candidate_when_persisted_protection_is_unreadable_or_changed(bool? currentIntent)
    {
        var pending = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, pending.Apply(_id, _sha, Candidate).State);
        var resumed = new FileSystemConfigStore.ApplyCoordinator(new FileSystemConfigStore(_paths), _proxy, new Policy(),
            () => currentIntent, _ => ProxyReadinessState.Ready);
        Assert.False(resumed.ReconcileAtStartup(false).Success);
        Assert.Equal(ConfigApplyState.RecoveryRequired, resumed.GetResult(_id).State);
        Assert.Equal(Candidate, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(1, _proxy.Restarts);
    }

    [Fact]
    public void Different_config_base_never_restarts_or_creates_an_apply_record()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Ready);
        Assert.Equal(ConfigApplyState.Conflict, coordinator.Apply(_id, new string('f', 64), Candidate).State);
        Assert.Equal(0, _proxy.Restarts);
        Assert.Equal(ConfigApplyState.Unknown, coordinator.GetResult(_id).State);
    }

    [Fact]
    public void New_operation_is_refused_with_the_actual_pending_id_without_creating_another_recovery()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        var second = Guid.NewGuid();
        var denied = coordinator.Apply(second, _sha, "cache = true\n");
        Assert.Equal(ConfigApplyState.Conflict, denied.State);
        Assert.Equal(second, denied.OperationId);
        Assert.Contains(_id.ToString(), denied.Message, StringComparison.Ordinal);
        Assert.Equal(ConfigApplyState.Unknown, coordinator.GetResult(second).State);
        Assert.Equal(_id, coordinator.GetLatestResult().OperationId);
        Assert.Equal(1, _proxy.Restarts);
    }

    [Fact]
    public void Explicit_restore_of_only_the_pending_id_reinstates_staged_files_and_prior_absence()
    {
        var store = new FileSystemConfigStore(_paths);
        var originalRule = new byte[] { 0xef, 0xbb, 0xbf, 97, 13, 10 };
        File.WriteAllBytes(_paths.RuleFilePath(RuleFileKind.BlockedNames), originalRule);
        Assert.True(store.WriteRuleFile(RuleFileKind.BlockedNames, "candidate.test\n").Success);
        Assert.True(store.WriteRuleFile(RuleFileKind.AllowedNames, "new.test\n").Success);
        var coordinator = Coordinator(text => text == Prior ? ProxyReadinessState.Ready : ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        Assert.Equal(ConfigApplyState.Unknown, coordinator.Restore(Guid.NewGuid()).State);
        Assert.Equal(Candidate, File.ReadAllText(_paths.ConfigFile));
        var recovered = coordinator.Restore(_id);
        Assert.Equal(ConfigApplyState.Restored, recovered.State);
        Assert.Equal(_sha.ToLowerInvariant(), recovered.BaseSha256);
        Assert.Equal(originalRule, File.ReadAllBytes(_paths.RuleFilePath(RuleFileKind.BlockedNames)));
        Assert.False(File.Exists(_paths.RuleFilePath(RuleFileKind.AllowedNames)));
        Assert.Equal(2, _proxy.Restarts);
        Assert.Equal(ConfigApplyState.Restored, coordinator.Restore(_id).State);
        Assert.Equal(2, _proxy.Restarts);
    }

    [Fact]
    public void A_new_protection_policy_can_block_an_unsafe_rollback_without_overwriting_current_files()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        var resumed = Coordinator(_ => ProxyReadinessState.Ready, protection: true, policy: new Policy
        {
            Evaluate = text => text == Prior ? PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "unsafe old config") : PlatformResult.Ok(),
        });
        var result = resumed.Restore(_id);
        Assert.Equal(ConfigApplyState.RecoveryRequired, result.State);
        Assert.Contains("unsafe old config", result.Message, StringComparison.Ordinal);
        Assert.Equal(Candidate, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(1, _proxy.Restarts);
    }

    [Fact]
    public void Explicit_user_stop_is_preserved_at_boot_while_old_bytes_are_restored()
    {
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown, protection: true);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, _sha, Candidate).State);
        Assert.True(new FileSystemConfigStore(_paths).WithRecordedStop(_proxy.Stop).Success);
        var reconciled = coordinator.ReconcileAtStartup(true);
        Assert.True(reconciled.Success && reconciled.Value);
        Assert.Equal(1, _proxy.Restarts);
        Assert.Equal(ProxyServiceState.Stopped, _proxy.State);
        Assert.Equal(Prior, File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void Only_the_operator_can_finalize_restored_remote_only_configuration_with_DNS_unverified()
    {
        const string remote = "listen_addresses=['192.0.2.8:5353']\n";
        File.WriteAllText(_paths.ConfigFile, remote);
        var originalSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_paths.ConfigFile))).ToLowerInvariant();
        var coordinator = Coordinator(_ => ProxyReadinessState.Unknown);
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.Apply(_id, originalSha, Candidate).State);
        // First prove an automatic rollback actually restores bytes but cannot attest this listener.
        _proxy.OnRestart = () =>
        {
            if (File.ReadAllText(_paths.ConfigFile) == Candidate)
            {
                _proxy.State = ProxyServiceState.Stopped;
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "candidate stopped");
            }
            return PlatformResult.Ok();
        };
        Assert.False(coordinator.ReconcileAtStartup(false).Success);
        Assert.Equal(remote, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(ConfigApplyState.RecoveryRequired, coordinator.GetResult(_id).State);
        var result = coordinator.Restore(_id);
        Assert.Equal(ConfigApplyState.RestoredUnverified, result.State);
        Assert.Equal(originalSha, result.BaseSha256);
        Assert.Equal(result, Coordinator(_ => throw new InvalidOperationException()).GetLatestResult());
        _proxy.OnRestart = null;
        Assert.Equal(ConfigApplyState.Applied,
            Coordinator(_ => ProxyReadinessState.Ready).Apply(Guid.NewGuid(), originalSha, Candidate).State);
    }

    [Fact]
    public void Readiness_uses_candidate_ports_and_only_numeric_loopback_targets()
    {
        var endpoints = ProxyApplyReadiness.LocalListeners("listen_addresses=['127.0.0.2:5301','[::]:5302','192.0.2.8:53','dns.example:53','0.0.0.0:5303']");
        Assert.Equal(new[] { new IPEndPoint(IPAddress.Parse("127.0.0.2"), 5301), new IPEndPoint(IPAddress.IPv6Loopback, 5302),
            new IPEndPoint(IPAddress.Loopback, 5303) }, endpoints);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, 53), Assert.Single(ProxyApplyReadiness.LocalListeners("cache=true")));
        Assert.Empty(ProxyApplyReadiness.LocalListeners("listen_addresses=[]"));
        Assert.Equal(new IPEndPoint(IPAddress.IPv6Loopback, 4443), Assert.Single(
            ProxyApplyReadiness.LocalListeners("listen_addresses=[]\n[local_doh]\nlisten_addresses=['[::1]:4443']")));
    }

    [Theory]
    [InlineData(true, true, true, true)]
    [InlineData(false, true, true, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, true, false, false)]
    public void Readiness_requires_the_owned_connection_and_the_same_process_and_listener_after_accept(
        bool acceptedOwner, bool sameProcess, bool stillListening, bool ready)
    {
        var listenerChecks = 0;
        var connected = false;
        bool Owns(int? peerPort)
        {
            if (peerPort.HasValue) { Assert.Equal(55123, peerPort.Value); connected = true; return acceptedOwner; }
            return ++listenerChecks == 1 || stillListening;
        }
        var result = ProxyApplyReadiness.ConfirmListener(new(IPAddress.Loopback, 5301), Owns, () => sameProcess,
            (_, owner, _) => Task.FromResult(owner(55123)), CancellationToken.None);
        Assert.True(connected);
        Assert.Equal(ready, result);
    }
}
