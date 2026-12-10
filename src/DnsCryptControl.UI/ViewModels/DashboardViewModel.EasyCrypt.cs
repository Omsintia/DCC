using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.UI.Models;
using DnsCryptControl.UI.Services;

namespace DnsCryptControl.UI.ViewModels;

public partial class DashboardViewModel
{
    private readonly IEasyCryptService? _easyCrypt;
    private bool? _appliedEasyCryptAllowsClassic;
    private CancellationTokenSource? _easyCryptPreflight;

    public bool HasEasyCrypt => _easyCrypt is not null;
    public bool IsEasyCryptManaged => _appliedEasyCryptAllowsClassic.HasValue;

    [ObservableProperty]
    private bool _easyCryptAllowClassic;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ApplyEasyCryptCommand))]
    private bool _isEasyCryptBusy;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CancelEasyCryptPreflightCommand))]
    private bool _canCancelEasyCryptPreflight;

    [ObservableProperty]
    private string? _easyCryptFeedback;

    public void PrepareEasyCryptMenu()
    {
        if (!IsEasyCryptBusy)
            EasyCryptAllowClassic = _appliedEasyCryptAllowsClassic ?? false;
    }

    private void SyncEasyCryptFallback(bool? allowsClassic)
    {
        // A routine refresh must not overwrite the user's current choice in the open dialog.
        if (_appliedEasyCryptAllowsClassic == allowsClassic) return;
        _appliedEasyCryptAllowsClassic = allowsClassic;
        EasyCryptAllowClassic = allowsClassic ?? false;
        OnPropertyChanged(nameof(IsEasyCryptManaged));
    }

    private bool CanApplyEasyCrypt(EasyCryptPreset? preset) =>
        _easyCrypt is not null && preset.HasValue && !IsEasyCryptBusy;

    [RelayCommand(CanExecute = nameof(CanCancelEasyCryptPreflight))]
    private void CancelEasyCryptPreflight()
    {
        if (!CanCancelEasyCryptPreflight) return;
        CanCancelEasyCryptPreflight = false;
        _easyCryptPreflight?.Cancel();
    }

    [RelayCommand(CanExecute = nameof(CanApplyEasyCrypt))]
    private async Task ApplyEasyCryptAsync(EasyCryptPreset? preset)
    {
        if (_easyCrypt is null || preset is not { } choice || IsEasyCryptBusy) return;
        if (_inFlight)
        {
            EasyCryptFeedback = "Wait for the current Dashboard action to finish, then choose the preset again.";
            return;
        }

        var allowClassic = choice == EasyCryptPreset.AnonymizedPostQuantum && EasyCryptAllowClassic;
        var preflight = new CancellationTokenSource();
        var ct = preflight.Token;
        _easyCryptPreflight = preflight;
        _inFlight = true;
        IsEasyCryptBusy = true;
        CanCancelEasyCryptPreflight = true;
        EasyCryptFeedback = "Checking Easy Crypt settings…";
        try
        {
            var result = await _easyCrypt.ApplyAsync(choice, allowClassic, () => BeginEasyCryptApplyAsync(ct), ct)
                .ConfigureAwait(false);
            _ui.Post(() => CanCancelEasyCryptPreflight = false);
            await RefreshAsync(_pollStatusOnly, CancellationToken.None).ConfigureAwait(false);
            _ui.Post(() => EasyCryptFeedback = result.Applied && !IsProtected
                ? $"{result.Message} Windows DNS protection is off."
                : result.Message);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _ui.Post(() => EasyCryptFeedback = "Easy Crypt cancelled. Settings were kept.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            _ui.Post(() => EasyCryptFeedback =
                "Easy Crypt could not confirm the changes. Check Save recovery in Configuration.");
        }
        finally
        {
            _ui.Post(() =>
            {
                CanCancelEasyCryptPreflight = false;
                _easyCryptPreflight = null;
                preflight.Dispose();
                _inFlight = false;
                IsEasyCryptBusy = false;
            });
        }
    }

    private Task BeginEasyCryptApplyAsync(CancellationToken ct)
    {
        // Disable cancellation on the UI thread before the service starts its transaction.
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ui.Post(() =>
        {
            if (!ct.IsCancellationRequested)
            {
                CanCancelEasyCryptPreflight = false;
                EasyCryptFeedback = "Applying Easy Crypt settings…";
            }
            ready.SetResult();
        });
        return ready.Task.WaitAsync(ct);
    }

    private static string? GetEasyCryptState(StatusResponse status) => status.EasyCryptAllowsClassic switch
    {
        null => null,
        true when status.EasyCryptState == "classic" => "classic",
        _ when status.EasyCryptState is "xwing" or "blocked" => status.EasyCryptState,
        _ => "checking",
    };

    private void SyncPassiveEasyCryptStatus(string? state)
    {
        // A helper status frame confirms the current route policy. Independent DNS diagnostics
        // keep precedence, and only a fresh full check may return a warning to verified green.
        if (Status is ProtectionStatusView.PartiallyProtected or ProtectionStatusView.DiagnosticsUnavailable)
            return;

        Status = state switch
        {
            "blocked" => ProtectionStatusView.EasyCryptPaused,
            "checking" => ProtectionStatusView.EasyCryptChecking,
            "classic" => ProtectionStatusView.EasyCryptClassic,
            _ when Status is ProtectionStatusView.EasyCryptPaused or ProtectionStatusView.EasyCryptChecking
                or ProtectionStatusView.EasyCryptClassic or ProtectionStatusView.HelperUnavailable
                or ProtectionStatusView.HelperIncompatible or ProtectionStatusView.ProxyStopped
                or ProtectionStatusView.Unprotected => ProtectionStatusView.Verifying,
            _ => Status,
        };
    }

    private static PostQuantumSummary DescribeEasyCryptRoute(string state, bool isProtected, bool proxyRunning) =>
        !proxyRunning || !isProtected
            ? new("Easy Crypt: the anonymized post-quantum preset is configured.")
            : state switch
            {
                "xwing" => new("Easy Crypt: anonymized post-quantum DNS is active (X-Wing)."),
                "classic" => new("Easy Crypt: standard DNSCrypt through a relay is active. Post-quantum DNS is unavailable."),
                "blocked" => new("Easy Crypt: DNS is paused until a route allowed by your settings is verified."),
                _ => new("Easy Crypt: waiting for confirmation of an allowed relay route."),
            };
}
