using DnsCryptControl.Core.Sources;

namespace DnsCryptControl.UI.Services;

public sealed record EasyCryptApplyResult(bool Applied, string Message);

public interface IEasyCryptService
{
    Task<EasyCryptApplyResult> ApplyAsync(EasyCryptPreset preset, bool allowClassic, Func<Task> applyStarting,
        CancellationToken ct);
}
