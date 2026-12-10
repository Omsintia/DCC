using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.UI.ViewModels;

namespace DnsCryptControl.UI.Services;

public sealed class EasyCryptService(IConfigFileService config, IHelperClient helper, Func<bool>? hasDrafts = null)
    : IEasyCryptService
{
    private const string ModeKey = "easy_crypt_mode";
    private const string Required = "require_xwing";
    private const string Preferred = "prefer_xwing";

    public async Task<EasyCryptApplyResult> ApplyAsync(EasyCryptPreset preset, bool allowClassic, Func<Task> applyStarting,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (hasDrafts?.Invoke() == true) return Drafts();
        var basis = config.Load();
        if (!basis.Success || basis.Text is null || basis.Sha256 is null)
            return new(false, basis.Error ?? "The active DNS configuration could not be read.");
        var status = await helper.GetStatusAsync(ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        if (status is not { Success: true, Value.ProtocolVersion: IpcProtocol.Version })
            return new(false, "Easy Crypt needs a running helper that matches this app.");

        string? candidate;
        string? reason;
        var parsed = TomlConfigDocument.Parse(basis.Text);
        IReadOnlyList<EasyCryptPair> pairs = [];
        bool forceTcp = false;
        if (preset is EasyCryptPreset.Anonymized or EasyCryptPreset.AnonymizedPostQuantum)
        {
            var probe = await helper.ProbeEasyCryptAsync(new(preset, allowClassic), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (probe is not { Success: true, Value: { } tested })
            {
                var mode = allowClassic ? Preferred : Required;
                bool changingActivePolicy = preset == EasyCryptPreset.AnonymizedPostQuantum &&
                    parsed.TryGetString(ModeKey, out var previous) && previous is Required or Preferred && previous != mode;
                if (!changingActivePolicy)
                    return new(false, probe?.Message ?? "The relay test could not be verified. This attempt saved no settings.");
                // Changing the policy on the selected profile is deliberate even during an outage.
                // The helper verifies the existing route pins and the engine's accepted mode.
                parsed.SetString(ModeKey, mode);
                candidate = parsed.ToText();
                return await SaveAsync(basis, candidate, applyStarting, ct).ConfigureAwait(false);
            }
            if (!string.Equals(tested.BaseSha256, basis.Sha256, StringComparison.OrdinalIgnoreCase))
                return new(false, "DNS settings changed while the relays were tested. Choose the preset again.");
            pairs = tested.Pairs;
            forceTcp = tested.ForceTcp;
        }

        var recipeInput = basis.Text;
        if (preset == EasyCryptPreset.Oblivious)
        {
            if (!TryAddOdohSources(parsed, recipeInput, out recipeInput))
                return new(false, "One of the ODoH source definitions differs from the Setup Guide. Review it in Configuration.");
        }
        if (!EasyCryptProfile.TryBuild(recipeInput, preset, pairs, forceTcp, allowClassic, out candidate, out reason) || candidate is null)
            return new(false, reason ?? "This preset is incompatible with the current DNS configuration.");

        if (hasDrafts?.Invoke() == true) return Drafts();
        if (preset == EasyCryptPreset.Oblivious)
        {
            ct.ThrowIfCancellationRequested();
            var cached = await helper.PlaceOdohCacheAsync(ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (cached is not { Success: true })
                return new(false, cached?.Message ?? "The helper could not verify the ODoH list caches.");
            var odoh = await helper.ProbeEasyCryptAsync(new(preset, false), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (odoh is not { Success: true, Value: { } testedOdoh })
                return new(false, odoh?.Message ?? "The guide's Oblivious DoH route could not be verified.");
            if (!string.Equals(testedOdoh.BaseSha256, basis.Sha256, StringComparison.OrdinalIgnoreCase))
                return new(false, "DNS settings changed while the ODoH route was tested. Choose the preset again.");
        }
        return await SaveAsync(basis, candidate, applyStarting, ct).ConfigureAwait(false);
    }

    private async Task<EasyCryptApplyResult> SaveAsync(ConfigLoadResult basis, string candidate, Func<Task> applyStarting,
        CancellationToken ct)
    {
        if (hasDrafts?.Invoke() == true) return Drafts();
        ct.ThrowIfCancellationRequested();
        var current = config.Load();
        if (!current.Success || current.Sha256 != basis.Sha256)
            return new(false, "DNS settings changed during setup. Choose the preset again.");
        if (string.Equals(basis.Text, candidate, StringComparison.Ordinal) && config is IConfigApplyRecovery recovery)
        {
            var previous = await recovery.CheckApplyAsync(null, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (previous.Kind is ConfigSaveOutcomeKind.Pending or ConfigSaveOutcomeKind.RecoveryRequired)
                return new(false, previous.Message ?? "An earlier configuration apply still needs recovery.");
            if (previous.Kind is ConfigSaveOutcomeKind.Applied or ConfigSaveOutcomeKind.Restored &&
                string.Equals(previous.BaseSha256, basis.Sha256, StringComparison.OrdinalIgnoreCase))
                return new(true, "The preset already matches the saved settings.");
        }

        await applyStarting().ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        var result = await config.SaveEasyCryptAsync(candidate, basis.Sha256!, hasDrafts, CancellationToken.None).ConfigureAwait(false);
        return result.Kind switch
        {
            ConfigSaveOutcomeKind.Applied => new(true, "Easy Crypt settings applied."),
            ConfigSaveOutcomeKind.Restored => new(false, result.Message ?? "The previous DNS settings were restored."),
            ConfigSaveOutcomeKind.Pending or ConfigSaveOutcomeKind.RecoveryRequired or ConfigSaveOutcomeKind.Unknown =>
                new(false, result.Message ?? "The save is unconfirmed. Check the configuration apply status before retrying."),
            _ => new(false, result.Message ?? "The preset could not be applied."),
        };
    }

    private static EasyCryptApplyResult Drafts() => new(false, "Save or discard your pending DNS edits before applying a preset.");

    internal static bool TryAddOdohSources(TomlConfigDocument doc, string text, out string configured)
    {
        configured = text;
        if (!doc.TryGetSubTables("sources", out var sources)) return false;
        var server = sources.FirstOrDefault(source => string.Equals(source.Name, "odoh-servers", StringComparison.OrdinalIgnoreCase));
        var relay = sources.FirstOrDefault(source => string.Equals(source.Name, "odoh-relays", StringComparison.OrdinalIgnoreCase));
        if (server is not null && !Matches("odoh-servers") || relay is not null && !Matches("odoh-relays")) return false;
        configured = ResolversViewModel.AppendMissingOdohSources(text, server is not null, relay is not null);
        return true;

        bool Matches(string name) =>
            sources.Count(source => string.Equals(source.Name, name, StringComparison.OrdinalIgnoreCase)) == 1 &&
            doc.TryGetString($"sources.{name}.cache_file", out var cache) && cache == name + ".md" &&
            doc.TryGetString($"sources.{name}.minisign_key", out var key) &&
            key == "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3" &&
            (!doc.TryGetString($"sources.{name}.prefix", out var prefix) || string.IsNullOrEmpty(prefix));
    }
}
