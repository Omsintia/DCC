using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Core.Validation;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;

namespace DnsCryptControl.Service.Windows;

public sealed partial class FileSystemConfigStore
{
    private bool _transactionLaunch;

    internal sealed class ApplyCoordinator(FileSystemConfigStore store, IProxyServiceController proxy,
        IConfigWritePolicy policy, Func<bool?> protectionEnabled, Func<string, ProxyReadinessState> checkReadiness,
        Func<DateTimeOffset?, (string? State, bool? AllowsClassic)>? easyCryptStatus = null,
        Func<bool>? verifyPresetRoute = null)
        : IConfigApplyCoordinator
    {
        private ManagedFileTransaction Journal => store._transaction;

        public ConfigApplyResult Apply(Guid operationId, string baseSha256, string tomlText) =>
            ApplyCore(operationId, baseSha256, tomlText, false);

        public ConfigApplyResult ApplyEasyCrypt(Guid operationId, string baseSha256, string tomlText) =>
            ApplyCore(operationId, baseSha256, tomlText, true);

        private ConfigApplyResult ApplyCore(Guid operationId, string baseSha256, string tomlText, bool easyCrypt)
        {
            if (operationId == Guid.Empty || !IsSha256Hex(baseSha256) || tomlText is null)
                return new(operationId, ConfigApplyState.Rejected, "A valid operation ID, configuration and base SHA-256 are required.");
            var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
                baseSha256.ToLowerInvariant() + (easyCrypt ? "\neasy-crypt\n" : "\n") + tomlText)));
            lock (store._configWriteLock)
            {
                try
                {
                    var known = Journal.Find(operationId);
                    if (!known.Success || known.Value is null) return NeedsRecovery(operationId, known.Message);
                    if (known.Value.OperationId == operationId)
                    {
                        if (!string.Equals(known.Value.RequestDigest, digest, StringComparison.OrdinalIgnoreCase))
                            return new(operationId, ConfigApplyState.Conflict, "This operation ID was already used for a different save.");
                        return IsPending(known.Value.Phase) ? Resume(known.Value) : ResultOf(operationId, known.Value);
                    }
                    var current = Journal.Inspect();
                    if (!current.Success || current.Value is null) return NeedsRecovery(operationId, current.Message);
                    if (IsPending(current.Value.Phase))
                        return new(operationId, ConfigApplyState.Conflict,
                            $"Save {current.Value.OperationId} needs recovery. Check that operation before applying another change.");
                    return Begin(operationId, digest, baseSha256, tomlText, easyCrypt);
                }
                catch (Exception ex) when (IsOperationalException(ex)) { return NeedsRecovery(operationId, ex.Message); }
            }
        }

        private ConfigApplyResult Begin(Guid id, string digest, string basis, string toml, bool easyCrypt)
        {
            var validation = ConfigValidator.Validate(TomlConfigDocument.Parse(toml));
            var error = validation.Issues.FirstOrDefault(i => i.Severity == ValidationSeverity.Error);
            if (error is not null) return new(id, ConfigApplyState.Rejected, error.Message);
            var gate = store.CheckConfigBase(basis);
            if (!gate.Success) return Refused(id, gate);
            gate = EasyCryptConfigPolicy.CheckEdit(ReadManagedText(store._paths.ConfigFile), toml, easyCrypt);
            if (!gate.Success) return Refused(id, gate);
            gate = policy.Check(toml);
            if (!gate.Success) return Refused(id, gate);
            var prior = State();
            if (prior is not (ProxyServiceState.Running or ProxyServiceState.Stopped))
                return new(id, ConfigApplyState.Rejected, "The current proxy state could not be confirmed. Reload before saving.");
            bool begun = false;
            var written = store.WriteCheckedConfig(toml, () =>
            {
                var currentBase = store.CheckConfigBase(basis);
                if (!currentBase.Success) return currentBase;
                var currentPolicy = policy.Check(toml);
                if (!currentPolicy.Success) return currentPolicy;
                if (State() != prior) return PlatformResult.Fail(PlatformErrorKind.Conflict, "Proxy state changed during validation.");
                var result = Journal.BeginApply(id, digest, prior == ProxyServiceState.Running, basis,
                    verifyPresetRoute: easyCrypt);
                begun = result.Success;
                return result;
            }, recordForApply: true, expectedBaseSha256: basis);
            if (!begun) return Refused(id, written);
            var status = Journal.Inspect();
            if (!status.Success || status.Value?.OperationId != id) return NeedsRecovery(id, status.Message);
            if (!written.Success) return Restore(status.Value);
            var marker = Journal.MarkRestarting(id);
            if (!marker.Success) return NeedsRecovery(id, marker.Message);
            return RestartCandidate(status.Value);
        }

        public ConfigApplyResult GetResult(Guid operationId)
        {
            lock (store._configWriteLock)
            {
                var found = Journal.Find(operationId);
                return found.Success && found.Value is { } status
                    ? ResultOf(operationId, status) : NeedsRecovery(operationId, found.Message);
            }
        }

        public ConfigApplyResult GetLatestResult()
        {
            lock (store._configWriteLock)
            {
                var latest = Journal.LatestResult();
                return latest.Success && latest.Value is { } status
                    ? ResultOf(status.OperationId ?? Guid.Empty, status) : NeedsRecovery(Guid.Empty, latest.Message);
            }
        }

        public ConfigApplyResult Restore(Guid operationId)
        {
            lock (store._configWriteLock)
            {
                try
                {
                    var found = Journal.Find(operationId);
                    if (!found.Success || found.Value is null) return NeedsRecovery(operationId, found.Message);
                    return found.Value.OperationId == operationId && IsPending(found.Value.Phase)
                        ? Restore(found.Value, explicitRequest: true) : ResultOf(operationId, found.Value);
                }
                catch (Exception ex) when (IsOperationalException(ex)) { return NeedsRecovery(operationId, ex.Message); }
            }
        }

        public PlatformResult<bool> ReconcileAtStartup(bool protection)
        {
            lock (store._configWriteLock)
            {
                try
                {
                    ManagedFileReplacement.RecoverDirectory(store._paths.BaseDir);
                    var read = Journal.Inspect();
                    if (!read.Success || read.Value is null)
                        return PlatformResult<bool>.Fail(read.Error, read.Message ?? "Cannot read the apply journal.");
                    var status = read.Value;
                    if (status.Phase == ManagedTransactionPhase.Staged)
                    {
                        var stage = Journal.ReconcileStaged();
                        if (!stage.Success) return PlatformResult<bool>.Fail(stage.Error, stage.Message ?? "Staged file state is unknown.");
                    }
                    if (!IsPending(status.Phase)) return PlatformResult<bool>.Ok(false);
                    if (protectionEnabled() != protection)
                        return PlatformResult<bool>.Fail(PlatformErrorKind.Conflict, "Protection intent changed or could not be read during startup. The pending save has been preserved.");
                    var result = Resume(status);
                    return result.State is ConfigApplyState.Applied or ConfigApplyState.Restored
                        ? PlatformResult<bool>.Ok(true)
                        : PlatformResult<bool>.Fail(PlatformErrorKind.OperationFailed, result.Message ?? "The interrupted save needs recovery.");
                }
                catch (Exception ex) when (IsOperationalException(ex))
                { return PlatformResult<bool>.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
            }
        }

        private ConfigApplyResult Resume(ManagedTransactionStatus status)
        {
            // A crash before MarkRestarting cannot have applied the complete candidate to the proxy.
            // After that marker, SCM Running could still describe the pre-save process. Reissue the
            // exact authorized restart only after rechecking candidate identities and current policy.
            if (status.Phase != ManagedTransactionPhase.Restarting || status.StopRequested)
                return Restore(status);
            return RestartCandidate(status);
        }

        private ConfigApplyResult RestartCandidate(ManagedTransactionStatus status)
        {
            var id = status.OperationId!.Value;
            var files = Journal.CheckCandidates();
            if (!files.Success) return NeedsRecovery(id, files.Message);
            var toml = ReadManagedText(store._paths.ConfigFile);
            if (!policy.Check(toml).Success) return Restore(status);
            if (State() is not (ProxyServiceState.Running or ProxyServiceState.Stopped))
                return NeedsRecovery(id, "The proxy has not reached a known service state.");
            var restart = InternalControl(proxy.Restart);
            if (!restart.Success)
                return restart.Error == PlatformErrorKind.InvalidArgument || State() == ProxyServiceState.Stopped ? Restore(status)
                    : NeedsRecovery(id, "The restart did not complete and the active configuration is unknown.");
            var readiness = checkReadiness(toml);
            if (readiness == ProxyReadinessState.Stopped && State() == ProxyServiceState.Stopped)
                return Restore(status);
            if (readiness != ProxyReadinessState.Ready || State() != ProxyServiceState.Running)
                return NeedsRecovery(id, "The candidate is on disk. The helper could not verify the restarted proxy listener.");
            var mode = EasyCryptEngineStatus.Mode(TomlConfigDocument.Parse(toml));
            bool routeReady = mode is not null
                ? VerifyEasyCryptActivation(toml, mode)
                : !status.VerifyPresetRoute || verifyPresetRoute?.Invoke() == true;
            if (!routeReady)
                return Restore(status);
            return Complete(id, ManagedTransactionPhase.Applied);
        }

        private bool VerifyEasyCryptActivation(string candidate, string mode)
        {
            if (easyCryptStatus is null || proxy.GetRunningSinceUtc() is not { } generation) return false;
            var original = Journal.ReadOriginalConfig();
            if (!original.Success) return false;
            var allowPaused = EasyCryptConfigPolicy.IsPolicyOnlyChange(original.Value, candidate);
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (watch.Elapsed < TimeSpan.FromSeconds(5))
            {
                var (state, allowsClassic) = easyCryptStatus(generation);
                if (allowsClassic == (mode == EasyCryptEngineStatus.Preferred) &&
                    (state == "xwing" || (state == "classic" && allowsClassic == true) || (state == "blocked" && allowPaused)))
                    return proxy.GetRunningSinceUtc() == generation;
                if (state == "blocked") return false;
                Thread.Sleep(125);
            }
            return false;
        }

        private ConfigApplyResult Restore(ManagedTransactionStatus status, bool explicitRequest = false)
        {
            var id = status.OperationId!.Value;
            var currentState = State();
            if (currentState is not (ProxyServiceState.Running or ProxyServiceState.Stopped))
                return NeedsRecovery(id, "The proxy state is unknown. Recovery will retry before changing files.");
            var protection = protectionEnabled();
            if (protection is null)
                return NeedsRecovery(id, "Cannot read the protection intent needed to restore the previous proxy state.");
            bool shouldRun = !status.StopRequested && (status.WasRunning == true || protection == true);
            var original = Journal.ReadOriginalConfig();
            if (!original.Success) return NeedsRecovery(id, original.Message);
            if (original.Value is null && (shouldRun || protection.Value))
                return NeedsRecovery(id, "The original configuration is absent and cannot support the current protection or running intent.");
            if (original.Value is { } config && policy.Check(config) is { Success: false } unsafeConfig)
                return NeedsRecovery(id, unsafeConfig.Message);
            var files = Journal.Restore();
            store.ReportQueryCaptureState();
            if (!files.Success) return NeedsRecovery(id, files.Message);

            if (shouldRun)
            {
                var previousToml = ReadManagedText(store._paths.ConfigFile);
                if (previousToml != original.Value)
                    return NeedsRecovery(id, "The restored configuration changed before the proxy could restart.");
                if (policy.Check(previousToml) is { Success: false } policyChange)
                    return NeedsRecovery(id, policyChange.Message);
                var restart = InternalControl(proxy.Restart);
                if (restart.Success && ProxyApplyReadiness.LocalListeners(previousToml).Count == 0 && State() == ProxyServiceState.Running)
                {
                    if (explicitRequest) return Complete(id, ManagedTransactionPhase.RestoredUnverified);
                    return NeedsRecovery(id, "The previous files are restored and the service is running. No configured local listener can be checked. Use Restore to acknowledge that DNS readiness is unverified.");
                }
                if (!restart.Success || checkReadiness(previousToml) != ProxyReadinessState.Ready || State() != ProxyServiceState.Running)
                    return NeedsRecovery(id, "The previous files are restored. The previous proxy listener has not been verified.");
            }
            else
            {
                if (currentState == ProxyServiceState.Running && !InternalControl(proxy.Stop).Success)
                    return NeedsRecovery(id, "The previous files are restored. The requested proxy stop could not be confirmed.");
                if (State() != ProxyServiceState.Stopped)
                    return NeedsRecovery(id, "The previous files are restored. The stopped proxy state could not be verified.");
            }
            return Complete(id, ManagedTransactionPhase.Restored);
        }

        private ConfigApplyResult Complete(Guid id, ManagedTransactionPhase phase)
        {
            var completed = Journal.Complete(id, phase); // Re-check every on-disk identity before recording a terminal result.
            return completed.Success ? GetResult(id) : NeedsRecovery(id, completed.Message);
        }

        private PlatformResult InternalControl(Func<PlatformResult> action)
        {
            store._transactionLaunch = true;
            try { return action(); }
            finally { store._transactionLaunch = false; }
        }

        private ProxyServiceState State()
        {
            var result = proxy.GetState();
            return result.Success ? result.Value : ProxyServiceState.Unknown;
        }
        private static bool IsPending(ManagedTransactionPhase phase) =>
            phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring;
        private static bool IsOperationalException(Exception ex) =>
            ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException;
        private static ConfigApplyResult Refused(Guid id, PlatformResult result) =>
            new(id, result.Error == PlatformErrorKind.Conflict ? ConfigApplyState.Conflict : ConfigApplyState.Rejected, result.Message);
        private static ConfigApplyResult NeedsRecovery(Guid id, string? reason) =>
            new(id, ConfigApplyState.RecoveryRequired, reason ?? "The helper could not confirm this save. Recovery is required.");
        private static ConfigApplyResult ResultOf(Guid id, ManagedTransactionStatus status) => status.Phase switch
        {
            ManagedTransactionPhase.Applied => new(id, ConfigApplyState.Applied, BaseSha256: status.ResultBaseSha256),
            ManagedTransactionPhase.Restored => new(id, ConfigApplyState.Restored, "The save did not complete. The previous files and proxy state were restored.", status.ResultBaseSha256),
            ManagedTransactionPhase.RestoredUnverified => new(id, ConfigApplyState.RestoredUnverified,
                "The previous files are restored and the service reported running. DNS readiness was unverified because no local listener was configured.", status.ResultBaseSha256),
            ManagedTransactionPhase.None => new(id, ConfigApplyState.Unknown),
            _ => NeedsRecovery(id, "The save has no confirmed terminal result. Retry the same operation to reconcile it."),
        };
    }
}
