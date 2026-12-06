using DnsCryptControl.Core.QueryLog;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Platform;
using DnsCryptControl.Platform.Diagnostics;
using DnsCryptControl.UI.Models;
using DnsCryptControl.UI.Services;
using DnsCryptControl.UI.Tests.Fakes;
using DnsCryptControl.UI.ViewModels;

namespace DnsCryptControl.UI.Tests;

public sealed class EasyCryptDashboardTests
{
    [Fact]
    public void ClassicRelayFallbackStartsUnchecked()
    {
        var service = new EasyCryptStub();
        using var dashboard = CreateDashboard(service: service);

        dashboard.PrepareEasyCryptMenu();
        Assert.False(dashboard.EasyCryptAllowClassic);
        dashboard.EasyCryptAllowClassic = true;
        Assert.Empty(service.Calls);
        dashboard.PrepareEasyCryptMenu();
        Assert.False(dashboard.EasyCryptAllowClassic);
    }

    [Theory]
    [InlineData(EasyCryptPreset.Direct, false)]
    [InlineData(EasyCryptPreset.Anonymized, false)]
    [InlineData(EasyCryptPreset.Oblivious, false)]
    [InlineData(EasyCryptPreset.AnonymizedPostQuantum, true)]
    public async Task PresetsUseFallbackOnlyForCombinedModeAndDoNotEnableProtection(EasyCryptPreset preset, bool allowsClassic)
    {
        var helper = new FakeHelperClient();
        var service = new EasyCryptStub();
        using var dashboard = CreateDashboard(helper, service);
        dashboard.EasyCryptAllowClassic = true;

        await dashboard.ApplyEasyCryptCommand.ExecuteAsync(preset);

        Assert.Equal((preset, allowsClassic), Assert.Single(service.Calls));
        Assert.Contains("Windows DNS protection is off", dashboard.EasyCryptFeedback);
        Assert.Empty(helper.EnableCalls);
        Assert.Equal(0, helper.DisableCalls);
        Assert.Empty(helper.PostQuantumCalls);
    }

    [Fact]
    public async Task ApplyDisablesOtherPresetCommandsWhilePending()
    {
        var pending = new TaskCompletionSource<EasyCryptApplyResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var service = new EasyCryptStub { Outcome = pending.Task };
        using var dashboard = CreateDashboard(service: service);

        var apply = dashboard.ApplyEasyCryptCommand.ExecuteAsync(EasyCryptPreset.AnonymizedPostQuantum);
        Assert.True(dashboard.IsEasyCryptBusy);
        Assert.False(dashboard.ApplyEasyCryptCommand.CanExecute(EasyCryptPreset.Direct));
        Assert.Contains("Checking", dashboard.EasyCryptFeedback);
        await dashboard.ApplyEasyCryptCommand.ExecuteAsync(EasyCryptPreset.Direct);
        Assert.Equal((EasyCryptPreset.AnonymizedPostQuantum, false), Assert.Single(service.Calls));

        pending.SetResult(new(false, "Save or discard your pending Configuration edits first."));
        await apply;
        Assert.False(dashboard.IsEasyCryptBusy);
        Assert.Contains("pending Configuration edits", dashboard.EasyCryptFeedback);
    }

    [Fact]
    public async Task PendingPresetCanBeCancelledBeforeSettingsAreApplied()
    {
        var pending = new TaskCompletionSource<EasyCryptApplyResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var service = new EasyCryptStub { Outcome = pending.Task };
        using var dashboard = CreateDashboard(service: service);

        var apply = dashboard.ApplyEasyCryptCommand.ExecuteAsync(EasyCryptPreset.AnonymizedPostQuantum);
        try
        {
            Assert.True(dashboard.CancelEasyCryptPreflightCommand.CanExecute(null));
            dashboard.CancelEasyCryptPreflightCommand.Execute(null);
            await apply.WaitAsync(TimeSpan.FromSeconds(2));

            Assert.False(dashboard.IsEasyCryptBusy);
            Assert.Contains("Settings were kept", dashboard.EasyCryptFeedback);
        }
        finally
        {
            pending.TrySetResult(new(false, "Preflight ended."));
            await apply;
        }
    }

    [Fact]
    public async Task PresetCannotBeCancelledAfterApplyStarts()
    {
        var pending = new TaskCompletionSource<EasyCryptApplyResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var service = new EasyCryptStub { Outcome = pending.Task, BeginApply = true };
        using var dashboard = CreateDashboard(service: service);

        var apply = dashboard.ApplyEasyCryptCommand.ExecuteAsync(EasyCryptPreset.Direct);
        Assert.False(dashboard.CancelEasyCryptPreflightCommand.CanExecute(null));
        dashboard.CancelEasyCryptPreflightCommand.Execute(null);
        Assert.False(apply.IsCompleted);

        pending.SetResult(new(true, "Preset saved."));
        await apply;
        Assert.Contains("Preset saved", dashboard.EasyCryptFeedback);
    }

    [Fact]
    public async Task PresetClickDuringAnotherDashboardActionExplainsTheWait()
    {
        var pending = new TaskCompletionSource<Result<ServiceLifecycleResponse>?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var helper = new FakeHelperClient { RestartProxyHandler = _ => pending.Task };
        var service = new EasyCryptStub();
        using var dashboard = CreateDashboard(helper, service);
        var restart = dashboard.RestartCommand.ExecuteAsync(null);
        try
        {
            await dashboard.ApplyEasyCryptCommand.ExecuteAsync(EasyCryptPreset.Direct);
            Assert.Empty(service.Calls);
            Assert.Contains("current Dashboard action", dashboard.EasyCryptFeedback);
        }
        finally
        {
            pending.SetResult(null);
            await restart;
        }
    }

    [Fact]
    public async Task SavedFallbackSyncsButRepeatedStatusDoesNotOverwriteTheOpenDraft()
    {
        var status = RouteStatus("classic", true);
        var helper = new FakeHelperClient { GetStatusHandler = _ => Reply(status) };
        using var dashboard = CreateDashboard(helper);

        await dashboard.RefreshAsync(CancellationToken.None);
        Assert.True(dashboard.IsEasyCryptManaged);
        Assert.True(dashboard.EasyCryptAllowClassic);
        dashboard.EasyCryptAllowClassic = false;
        await dashboard.RefreshAsync(CancellationToken.None);
        Assert.False(dashboard.EasyCryptAllowClassic);
        dashboard.PrepareEasyCryptMenu();
        Assert.True(dashboard.EasyCryptAllowClassic);

        status = RouteStatus(null, null);
        await dashboard.RefreshAsync(CancellationToken.None);
        Assert.False(dashboard.IsEasyCryptManaged);
        Assert.False(dashboard.EasyCryptAllowClassic);
    }

    [Theory]
    [InlineData("checking", false, true, false, ProtectionStatusView.EasyCryptChecking)]
    [InlineData("blocked", false, true, false, ProtectionStatusView.EasyCryptPaused)]
    [InlineData("blocked", false, false, false, ProtectionStatusView.PartiallyProtected)]
    [InlineData("classic", true, true, true, ProtectionStatusView.EasyCryptClassic)]
    [InlineData("classic", false, true, true, ProtectionStatusView.EasyCryptChecking)]
    [InlineData("xwing", false, true, true, ProtectionStatusView.ProtectedVerified)]
    public async Task CombinedRouteStatusMatchesDiagnostics(string state, bool allowsClassic, bool allLoopback,
        bool proxyAnswered, ProtectionStatusView expected)
    {
        var helper = new FakeHelperClient
        {
            GetStatusHandler = _ => Reply(RouteStatus(state, allowsClassic)),
            RunDiagnosticsHandler = _ => Task.FromResult<Result<DiagnosticsSnapshot>?>(
                Result<DiagnosticsSnapshot>.Ok(FakeHelperClient.MakeSnapshot(allLoopback, proxyAnswered))),
        };
        using var dashboard = CreateDashboard(helper, isProtected: true);

        await dashboard.RefreshAsync(CancellationToken.None);

        Assert.Equal(expected, dashboard.Status);
        Assert.True(dashboard.IsProtected);
    }

    [Fact]
    public async Task IncompatibleHelperClearsSavedFallbackAndCannotConfirmRoute()
    {
        var status = RouteStatus("classic", true);
        var helper = new FakeHelperClient { GetStatusHandler = _ => Reply(status) };
        using var dashboard = CreateDashboard(helper, isProtected: true);
        await dashboard.RefreshAsync(CancellationToken.None);
        Assert.Equal(ProtectionStatusView.EasyCryptClassic, dashboard.Status);

        status = status with { ProtocolVersion = IpcProtocol.Version + 1 };
        await dashboard.RefreshAsync(CancellationToken.None);

        Assert.Equal(ProtectionStatusView.HelperIncompatible, dashboard.Status);
        Assert.False(dashboard.EasyCryptAllowClassic);
        Assert.DoesNotContain("active", dashboard.PostQuantumSummary.Text);
    }

    [Theory]
    [InlineData(true, ProtectionStatusView.EasyCryptPaused)]
    [InlineData(false, ProtectionStatusView.PartiallyProtected)]
    public async Task FullRefreshUsesRouteStatusFromAfterDiagnostics(bool allLoopback, ProtectionStatusView expected)
    {
        var current = RouteStatus("xwing", false);
        var helper = new FakeHelperClient
        {
            GetStatusHandler = _ => Reply(current),
            RunDiagnosticsHandler = _ =>
            {
                current = RouteStatus("blocked", false);
                return Task.FromResult<Result<DiagnosticsSnapshot>?>(
                    Result<DiagnosticsSnapshot>.Ok(FakeHelperClient.MakeSnapshot(allLoopback)));
            },
        };
        using var dashboard = CreateDashboard(helper, isProtected: true);

        await dashboard.RefreshAsync(CancellationToken.None);

        Assert.Equal(expected, dashboard.Status);
        Assert.Contains("DNS is paused", dashboard.PostQuantumSummary.Text);
    }

    [Fact]
    public async Task FullRefreshCannotUseOldProcessDiagnosticsToVerifyReplacementProcess()
    {
        var current = RouteStatus("xwing", false) with { ProxyStartedUtc = DateTimeOffset.UtcNow.AddSeconds(-5) };
        var helper = new FakeHelperClient
        {
            GetStatusHandler = _ => Reply(current),
            RunDiagnosticsHandler = _ =>
            {
                current = current with { ProxyStartedUtc = current.ProxyStartedUtc!.Value.AddSeconds(1) };
                return Task.FromResult<Result<DiagnosticsSnapshot>?>(
                    Result<DiagnosticsSnapshot>.Ok(FakeHelperClient.MakeSnapshot()));
            },
        };
        using var dashboard = CreateDashboard(helper, isProtected: true);

        await dashboard.RefreshAsync(CancellationToken.None);

        Assert.Equal(ProtectionStatusView.Verifying, dashboard.Status);
    }

    [Fact]
    public async Task PassiveTrayPollingReportsRouteLossWithoutSendingDiagnosticQueries()
    {
        var status = RouteStatus("xwing", false);
        var helper = new FakeHelperClient { GetStatusHandler = _ => Reply(status) };
        using var dashboard = CreateDashboard(helper, isProtected: true);
        await dashboard.RefreshAsync(CancellationToken.None);
        Assert.Equal(ProtectionStatusView.ProtectedVerified, dashboard.Status);

        status = RouteStatus("blocked", false);
        await dashboard.RefreshAsync(statusOnly: true, CancellationToken.None);
        Assert.Equal(ProtectionStatusView.EasyCryptPaused, dashboard.Status);

        status = RouteStatus("xwing", false);
        await dashboard.RefreshAsync(statusOnly: true, CancellationToken.None);
        Assert.Equal(ProtectionStatusView.Verifying, dashboard.Status);
        Assert.Equal(1, helper.RunDiagnosticsCalls);
    }

    [Fact]
    public async Task PassiveTrayPollingPreservesTheExistingAdapterLeakVerdict()
    {
        var status = RouteStatus("xwing", true);
        var helper = new FakeHelperClient
        {
            GetStatusHandler = _ => Reply(status),
            RunDiagnosticsHandler = _ => Task.FromResult<Result<DiagnosticsSnapshot>?>(
                Result<DiagnosticsSnapshot>.Ok(FakeHelperClient.MakeSnapshot(allLoopback: false))),
        };
        using var dashboard = CreateDashboard(helper, isProtected: true);
        await dashboard.RefreshAsync(CancellationToken.None);

        status = RouteStatus("classic", true);
        await dashboard.RefreshAsync(statusOnly: true, CancellationToken.None);

        Assert.Equal(ProtectionStatusView.PartiallyProtected, dashboard.Status);
        Assert.Equal(1, helper.RunDiagnosticsCalls);
    }

    private static DashboardViewModel CreateDashboard(FakeHelperClient? helper = null, EasyCryptStub? service = null,
        bool isProtected = false) => new(helper ?? new FakeHelperClient(), new StateReader(isProtected), new ResolverReader(),
            new InlineDispatcher(), new EmptyQuerySession(), new UiStateStoreStub(), easyCrypt: service);

    private static StatusResponse RouteStatus(string? state, bool? allowsClassic) =>
        new(true, "resolver", false, false, IpcProtocol.Version, "1.0.0", EasyCryptState: state, EasyCryptAllowsClassic: allowsClassic);

    private static Task<Result<StatusResponse>?> Reply(StatusResponse status) =>
        Task.FromResult<Result<StatusResponse>?>(Result<StatusResponse>.Ok(status));

    private sealed class EasyCryptStub : IEasyCryptService
    {
        public List<(EasyCryptPreset, bool)> Calls { get; } = [];
        public Task<EasyCryptApplyResult> Outcome { get; init; } = Task.FromResult(new EasyCryptApplyResult(true, "Preset saved."));
        public bool BeginApply { get; init; }

        public async Task<EasyCryptApplyResult> ApplyAsync(EasyCryptPreset preset, bool allowClassic, Func<Task> applyStarting,
            CancellationToken ct)
        {
            Calls.Add((preset, allowClassic));
            if (BeginApply)
            {
                await applyStarting();
                return await Outcome;
            }
            return await Outcome.WaitAsync(ct);
        }
    }

    private sealed class StateReader(bool isProtected) : IProtectionStateReader
    {
        public ProtectionIntent Read() => new(isProtected, false, false);
    }

    private sealed class ResolverReader : IActiveResolverReader
    {
        public ResolverListEntry? ReadPrimaryEntry() => null;
    }

    private sealed class InlineDispatcher : IUiDispatcher
    {
        public void Post(Action action) => action();
    }

    private sealed class EmptyQuerySession : IQueryLogSession
    {
        public bool LoggingActive => false;
        public bool CaptureNeedsAttention => false;
        public bool HadReadError => false;
        public QueryLogStats Stats => QueryLogStats.Empty;
        public IReadOnlyList<DomainQueryCount> TopDomains => [];
        public IReadOnlyList<QueryRowViewModel> RecentRows(int max) => [];
        public event EventHandler? Changed { add { } remove { } }
    }

    private sealed class UiStateStoreStub : IUiStateStore
    {
        public UiState Load() => new();
        public void Save(UiState state) { }
    }
}
