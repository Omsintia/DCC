namespace DnsCryptControl.Platform;

/// <summary>Helper-owned configuration apply, restart and recovery. Result lookup is read-only.</summary>
public interface IConfigApplyCoordinator
{
    ConfigApplyResult Apply(Guid operationId, string baseSha256, string tomlText);
    ConfigApplyResult ApplyEasyCrypt(Guid operationId, string baseSha256, string tomlText) =>
        new(operationId, ConfigApplyState.Rejected, "The helper does not support applying Easy Crypt presets.");
    ConfigApplyResult GetResult(Guid operationId);
    ConfigApplyResult GetLatestResult();
    ConfigApplyResult Restore(Guid operationId);
}

public enum ConfigApplyState
{
    Unknown,
    Pending,
    Applied,
    Restored,
    RecoveryRequired,
    Rejected,
    Conflict,
    RestoredUnverified,
}

/// <summary>BaseSha256 identifies the effective on-disk configuration when verified by the helper.</summary>
public sealed record ConfigApplyResult(Guid OperationId, ConfigApplyState State, string? Message = null, string? BaseSha256 = null);
