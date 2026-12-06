using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using DnsCryptControl.UI.Services;

namespace DnsCryptControl.UI.ViewModels;

public partial class ConfigurationViewModel
{
    private Guid? _offeredRestore;
    private Guid? _editorOperation;
    private string? _submittedEditorText;

    [ObservableProperty] private string _receiptId = "";
    [ObservableProperty] private string? _receiptStatus;
    [ObservableProperty] private bool _offerRestore;
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RestoreReceiptCommand))]
    private bool _confirmRestore;
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckReceiptCommand))]
    [NotifyCanExecuteChangedFor(nameof(RestoreReceiptCommand))]
    private bool _receiptBusy;

    partial void OnReceiptIdChanged(string value)
    {
        ClearRestoreOffer();
        ReceiptStatus = null;
    }

    private void ClearRestoreOffer()
    {
        _offeredRestore = null;
        OfferRestore = false;
        ConfirmRestore = false;
        RestoreReceiptCommand.NotifyCanExecuteChanged();
    }

    private bool CanCheckReceipt => !ReceiptBusy;
    private bool CanRestoreReceipt => !ReceiptBusy && ConfirmRestore && _offeredRestore is { } offered &&
        Guid.TryParse(ReceiptId, out var entered) && entered == offered;

    [RelayCommand(CanExecute = nameof(CanCheckReceipt))]
    private async Task CheckReceiptAsync()
    {
        if (ReceiptBusy || _configFile is not IConfigApplyRecovery recovery) return;
        var entered = ReceiptId.Trim();
        Guid? id = null;
        ClearRestoreOffer();
        if (entered.Length != 0)
        {
            if (!Guid.TryParse(entered, out var parsed) || parsed == Guid.Empty)
            {
                ReceiptStatus = "Enter a valid operation ID.";
                return;
            }
            id = parsed;
        }
        ReceiptBusy = true;
        try
        {
            var result = await recovery.CheckApplyAsync(id, CancellationToken.None).ConfigureAwait(false);
            _ui.Post(() =>
            {
                if (ReceiptId.Trim() == entered) ShowReceipt(result, allowRestore: true);
            });
        }
        finally { _ui.Post(() => ReceiptBusy = false); }
    }

    [RelayCommand(CanExecute = nameof(CanRestoreReceipt))]
    private async Task RestoreReceiptAsync()
    {
        if (!CanRestoreReceipt || _offeredRestore is not { } id || _configFile is not IConfigApplyRecovery recovery) return;
        ReceiptBusy = true;
        ClearRestoreOffer();
        try
        {
            var result = await recovery.RestoreApplyAsync(id, CancellationToken.None).ConfigureAwait(false);
            _ui.Post(() =>
            {
                if (Guid.TryParse(ReceiptId, out var current) && current == id)
                    ShowReceipt(result, allowRestore: false); // another action requires a fresh check and confirmation
            });
        }
        finally { _ui.Post(() => ReceiptBusy = false); }
    }

    private void ShowReceipt(ConfigSaveOutcome result, bool allowRestore)
    {
        if (result.OperationId is { } id) ReceiptId = id.ToString();
        ClearRestoreOffer();
        ReceiptStatus = !string.IsNullOrWhiteSpace(result.Message) ? result.Message : result.Kind switch
        {
            ConfigSaveOutcomeKind.Applied => "The proxy accepted the saved configuration.",
            ConfigSaveOutcomeKind.Restored => "The previous configuration was restored.",
            ConfigSaveOutcomeKind.RestoredUnverified => "The previous files were restored. DNS readiness is unverified.",
            ConfigSaveOutcomeKind.Pending => "The helper is still processing this save.",
            ConfigSaveOutcomeKind.RecoveryRequired => "This save needs recovery.",
            ConfigSaveOutcomeKind.Conflict => "The files changed after this save was prepared.",
            ConfigSaveOutcomeKind.Rejected => "The helper refused this configuration.",
            _ => "The helper could not confirm the result of this save.",
        };
        if (allowRestore && result.OperationId is { } recoverable &&
            result.Kind is ConfigSaveOutcomeKind.Pending or ConfigSaveOutcomeKind.RecoveryRequired)
        {
            _offeredRestore = recoverable;
            OfferRestore = true;
        }
        if (result.OperationId == _editorOperation && _editorOperation.HasValue &&
            result.Kind is ConfigSaveOutcomeKind.Restored or ConfigSaveOutcomeKind.RestoredUnverified or ConfigSaveOutcomeKind.Applied)
        {
            BaseSha256 = result.BaseSha256 ?? BaseSha256;
            if (result.Kind == ConfigSaveOutcomeKind.Applied && result.BaseSha256 is not null && RawText == _submittedEditorText)
                IsDirty = false;
            _editorOperation = null;
            _submittedEditorText = null;
        }
    }
}
