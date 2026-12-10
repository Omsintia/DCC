using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;

namespace DnsCryptControl.UI.Services;

/// <summary>
/// D2: the single read-modify-write path for <c>dnscrypt-proxy.toml</c> (§4.2/§7.3).
/// <see cref="Load"/> follows <see cref="ActiveResolverReader"/>'s fail-closed off-disk
/// read pattern (path-injected ctor defaulting to the real <c>%ProgramData%</c> path;
/// never throws). Per IC-9 the file is read ONCE as bytes: the sha covers the raw bytes
/// (including any BOM — the helper hashes on-disk bytes, so hashing anything re-encoded
/// would manufacture false conflicts), while the returned text strips a single leading
/// U+FEFF so the BOM never reaches the parser or the saved file.
/// <see cref="SaveAndApplyAsync"/> owns the whole save orchestration; the UI never
/// writes the file itself.
/// </summary>
public sealed class ConfigFileService : IConfigFileService, IConfigApplyRecovery, IDisposable
{
    private readonly IHelperClient _helper;
    private readonly string _configFilePath;
    // All editors share this service. Keep the operation identity across a broken pipe and
    // serialize their requests so a later click can only look up an ambiguous in-flight write.
    private readonly SemaphoreSlim _saveGate = new(1, 1);
    private ApplyConfigPayload? _outstanding;

    public ConfigFileService(IHelperClient helper, string? configFilePath = null)
    {
        ArgumentNullException.ThrowIfNull(helper);
        _helper = helper;
        _configFilePath = configFilePath ?? UiPaths.ConfigFile;
    }

    public ConfigLoadResult Load()
    {
        try
        {
            if (!File.Exists(_configFilePath))
            {
                return ConfigLoadResult.Fail($"Config file not found: {_configFilePath}");
            }

            // Reject a pathologically large file BEFORE reading it: a corrupt/mis-encoded config
            // (or a log written into it) would otherwise throw the raw "file is too long" IOException
            // at ~2 GB or balloon this process's memory. Fail cleanly and actionably instead.
            if (ConfigReadGuard.IsOversized(_configFilePath, out var oversizeLen))
            {
                return ConfigLoadResult.Fail(ConfigReadGuard.OversizeMessage(oversizeLen));
            }

            var bytes = File.ReadAllBytes(_configFilePath);
            var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

            // Encoding.UTF8.GetString never throws — invalid sequences (e.g. a UTF-16
            // file on disk) decode to U+FFFD and surface downstream as parse errors in
            // validation; the sha above is still byte-exact either way.
            var text = Encoding.UTF8.GetString(bytes);
            if (text.Length > 0 && text[0] == '\uFEFF')
            {
                text = text[1..]; // IC-9: strip a SINGLE leading BOM character only
            }

            return ConfigLoadResult.Ok(text, sha256);
        }
        catch (IOException ex)
        {
            return ConfigLoadResult.Fail($"Could not read config file: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            return ConfigLoadResult.Fail($"Could not read config file: {ex.Message}");
        }
    }

    public Task<ConfigSaveOutcome> SaveAndApplyAsync(string candidateText, string baseSha256, CancellationToken ct) =>
        SaveAndApplyCoreAsync(candidateText, baseSha256, false, null, ct);

    public Task<ConfigSaveOutcome> SaveEasyCryptAsync(string candidateText, string baseSha256, Func<bool>? hasDrafts, CancellationToken ct) =>
        SaveAndApplyCoreAsync(candidateText, baseSha256, true, hasDrafts, ct);

    private async Task<ConfigSaveOutcome> SaveAndApplyCoreAsync(string candidateText, string baseSha256,
        bool easyCrypt, Func<bool>? hasDrafts, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(candidateText);
        ArgumentNullException.ThrowIfNull(baseSha256);

        await _saveGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var status = await _helper.GetStatusAsync(ct).ConfigureAwait(false);
            if (status is not { Success: true, Value: not null })
                return _outstanding is { } previous ? Uncertain(previous.OperationId) :
                    new(ConfigSaveOutcomeKind.HelperUnavailable, "The helper is unavailable. The save was not sent.");
            if (status.Value.ProtocolVersion != IpcProtocol.Version)
                return new(ConfigSaveOutcomeKind.HelperIncompatible,
                    $"Helper protocol version {status.Value.ProtocolVersion} does not match this app ({IpcProtocol.Version}). Update both before saving.");

            if (_outstanding is { } existing)
            {
                var prior = await LookupAsync(existing.OperationId, ct).ConfigureAwait(false);
                if (_outstanding is null && (existing.TomlText != candidateText || existing.BaseSha256 != baseSha256 ||
                    existing.EasyCryptPreset != easyCrypt))
                    return new(ConfigSaveOutcomeKind.Conflict,
                        $"The previous save ({existing.OperationId}) finished with status {prior.Kind}. Review the current configuration before applying your newer edits.");
                return prior;
            }

            var request = new ApplyConfigPayload(Guid.NewGuid(), baseSha256, candidateText, easyCrypt);
            var envelope = new IpcRequest(IpcCommandType.ApplyConfig, IpcSerializer.SerializePayload(request));
            if (IpcSerializer.IsConfigRequestTooLarge(IpcSerializer.Serialize(envelope)))
                return new(ConfigSaveOutcomeKind.TooLarge, "The configuration exceeds the 1 MiB request limit. Trim it before saving.");
            if (hasDrafts?.Invoke() == true)
                return new(ConfigSaveOutcomeKind.Conflict, "Save or discard your pending DNS edits before applying a preset.");

            _outstanding = request;
            try
            {
                var reply = await _helper.ApplyConfigAsync(request, ct).ConfigureAwait(false);
                if (reply is { Success: false } && reply.Code is IpcErrorCode.ValidationFailed or IpcErrorCode.Conflict or IpcErrorCode.NotAuthorized or IpcErrorCode.Unsupported)
                {
                    _outstanding = null;
                    return new(reply.Code == IpcErrorCode.Conflict ? ConfigSaveOutcomeKind.Conflict : ConfigSaveOutcomeKind.Rejected,
                        reply.Message ?? "The helper refused the configuration.");
                }
                if (reply is { Success: true, Value: { } result } && result.OperationId == request.OperationId && result.State != ConfigApplyState.Pending)
                    return Receive(result);
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                if (ct.IsCancellationRequested) return Uncertain(request.OperationId);
            }

            return await LookupAsync(request.OperationId, ct).ConfigureAwait(false);
        }
        finally
        {
            _saveGate.Release();
        }
    }

    public async Task<ConfigSaveOutcome> CheckApplyAsync(Guid? operationId, CancellationToken ct)
    {
        await _saveGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await LookupAsync(operationId ?? _outstanding?.OperationId, ct, explicitReview: true).ConfigureAwait(false);
        }
        finally { _saveGate.Release(); }
    }

    public async Task<ConfigSaveOutcome> RestoreApplyAsync(Guid operationId, CancellationToken ct)
    {
        await _saveGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (operationId == Guid.Empty) return new(ConfigSaveOutcomeKind.Unknown, "An operation ID is required.");
            var status = await _helper.GetStatusAsync(ct).ConfigureAwait(false);
            if (status is not { Success: true, Value: not null } || status.Value.ProtocolVersion != IpcProtocol.Version)
                return new(ConfigSaveOutcomeKind.HelperUnavailable, "A matching helper is required before restoring this operation.", OperationId: operationId);
            // Re-read under the same client gate. A receipt may have become terminal since the
            // confirmation was displayed. The helper checks again against its current journal.
            var before = await LookupAsync(operationId, ct).ConfigureAwait(false);
            if (before.Kind is not (ConfigSaveOutcomeKind.Pending or ConfigSaveOutcomeKind.RecoveryRequired)) return before;
            try
            {
                var reply = await _helper.RestoreConfigApplyAsync(operationId, ct).ConfigureAwait(false);
                if (reply is { Success: true, Value: { } result } && result.OperationId == operationId)
                    return Receive(result);
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                if (ct.IsCancellationRequested) return Uncertain(operationId);
            }
            return await LookupAsync(operationId, ct).ConfigureAwait(false);
        }
        finally { _saveGate.Release(); }
    }

    private async Task<ConfigSaveOutcome> LookupAsync(Guid? id, CancellationToken ct, bool explicitReview = false)
    {
        try
        {
            var reply = await _helper.GetConfigApplyResultAsync(id, ct).ConfigureAwait(false);
            if (reply is { Success: true, Value: { } result } && (id is null || result.OperationId == id))
            {
                if (result.OperationId == Guid.Empty)
                    return result.State == ConfigApplyState.Unknown
                        ? new(ConfigSaveOutcomeKind.Unknown, result.Message ?? "The helper has no recorded save operation.")
                        : new(ConfigSaveOutcomeKind.RecoveryRequired, result.Message ?? "The helper could not identify the active recovery operation.");
                if (explicitReview && result.State == ConfigApplyState.Unknown)
                {
                    if (_outstanding?.OperationId == result.OperationId) _outstanding = null;
                    return new(ConfigSaveOutcomeKind.Unknown, $"The helper has no record of operation {result.OperationId}. Review the configuration on disk before starting a new save.", OperationId: result.OperationId);
                }
                return Receive(result);
            }
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            // An unavailable receipt says nothing about the files or the proxy.
        }
        return id is { } specific ? Uncertain(specific) :
            new(ConfigSaveOutcomeKind.Unknown, "The latest save result could not be read from the helper.");
    }

    private ConfigSaveOutcome Receive(ConfigApplyResult result)
    {
        var kind = result.State switch
        {
            ConfigApplyState.Applied => ConfigSaveOutcomeKind.Applied,
            ConfigApplyState.Restored => ConfigSaveOutcomeKind.Restored,
            ConfigApplyState.RestoredUnverified => ConfigSaveOutcomeKind.RestoredUnverified,
            ConfigApplyState.RecoveryRequired => ConfigSaveOutcomeKind.RecoveryRequired,
            ConfigApplyState.Pending => ConfigSaveOutcomeKind.Pending,
            ConfigApplyState.Conflict => ConfigSaveOutcomeKind.Conflict,
            ConfigApplyState.Rejected => ConfigSaveOutcomeKind.Rejected,
            _ => ConfigSaveOutcomeKind.Unknown,
        };
        string? message = kind switch
        {
            ConfigSaveOutcomeKind.Restored => "The helper restored the previous configuration.",
            ConfigSaveOutcomeKind.RestoredUnverified => "The previous files and service state were restored. DNS readiness could not be verified.",
            ConfigSaveOutcomeKind.RecoveryRequired => $"The helper could not finish recovery for save {result.OperationId}. Check Save recovery in Configuration.",
            ConfigSaveOutcomeKind.Pending => $"The helper is still processing save {result.OperationId}. Check it under Save recovery in Configuration.",
            ConfigSaveOutcomeKind.Unknown => Uncertain(result.OperationId).Message,
            _ => null,
        };
        if (!string.IsNullOrWhiteSpace(result.Message))
            message = message is null ? result.Message : message + " " + result.Message;

        if (_outstanding?.OperationId == result.OperationId && kind is not (ConfigSaveOutcomeKind.Pending or ConfigSaveOutcomeKind.Unknown or ConfigSaveOutcomeKind.RecoveryRequired))
            _outstanding = null;
        var sha = result.BaseSha256 is { Length: 64 } verified && verified.All(char.IsAsciiHexDigit) ? verified : null;
        return new(kind, message, sha, result.OperationId);
    }

    private static ConfigSaveOutcome Uncertain(Guid id) =>
        new(ConfigSaveOutcomeKind.Unknown, $"The result of save {id} is unknown. Check it under Save recovery in Configuration.", OperationId: id);

    public void Dispose() => _saveGate.Dispose();
}
