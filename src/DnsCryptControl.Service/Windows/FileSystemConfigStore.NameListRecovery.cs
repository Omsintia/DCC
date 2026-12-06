using System.Globalization;
using DnsCryptControl.Core.Rules;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Service.Windows;

public sealed partial class FileSystemConfigStore
{
    internal PlatformResult LaunchWithNameListRecovery(Func<PlatformResult> launch)
    {
        lock (_configWriteLock)
        {
            // Ordinary starts can repair TOML, so only the transaction may launch its pending files.
            if (!_transactionLaunch && AllowUnrelatedWrite() is { Success: false } pending)
                return pending;
            PlatformResult prepared;
            try
            {
                // An explicit apply/rollback rechecks rules but cannot silently alter the checked files.
                prepared = RecoverNameLists(allowUnwiring: !_transactionLaunch);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                prepared = PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message);
            }
            return prepared.Success ? launch() : prepared;
        }
    }

    private PlatformResult RecoverNameLists(bool allowUnwiring)
    {
        if ((File.GetAttributes(_paths.BaseDir) & FileAttributes.ReparsePoint) != 0)
            return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "Cannot validate name lists in a linked configuration directory.");
        var original = ReadManagedText(_paths.ConfigFile);
        var doc = TomlConfigDocument.Parse(original);
        if (doc.HasErrors)
            return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "The proxy configuration has TOML errors. Repair it before starting.");

        var checkedRegex = false;
        var inputs = new List<(string Path, string Text)>();
        var rejected = new List<(string FileName, int? Line)>();
        foreach (var kind in NameListKinds)
        {
            var path = _paths.RuleFilePath(kind);
            var keys = NameListKeys.Where(key => doc.TryGetString(key, out var configured) &&
                SafePath.IsManagedPath(configured, _paths.BaseDir, path)).ToArray();
            if (keys.Length == 0) continue;

            var text = ReadManagedText(path, preserveNameListBytes: true);
            inputs.Add((path, text));
            if (!NameRuleFile.ContainsRegexDirective(text)) continue;
            checkedRegex = true;
            var result = _checkNameList(kind, text, doc);
            if (result.Success) continue;
            if (!allowUnwiring || result.Error != PlatformErrorKind.InvalidArgument) return result;

            foreach (var key in keys)
                if (!doc.RemoveKey(key))
                    return PlatformResult.Fail(PlatformErrorKind.OperationFailed, $"Cannot safely disable the rejected list at {key}.");
            rejected.Add((Path.GetFileName(path), RejectedLine(result.Message)));
        }
        if (!checkedRegex) return PlatformResult.Ok();
        if (rejected.Count == 0) return CheckRecoveryInputs(original, inputs);
        var repaired = NameListRecoveryNotice.ReplaceLatest(doc.ToText(), rejected);
        return WriteCheckedConfig(repaired, () => CheckRecoveryInputs(original, inputs));
    }

    private PlatformResult CheckRecoveryInputs(string config, List<(string Path, string Text)> inputs)
    {
        if (ReadManagedText(_paths.ConfigFile) != config ||
            inputs.Any(list => ReadManagedText(list.Path, preserveNameListBytes: true) != list.Text))
            return PlatformResult.Fail(PlatformErrorKind.Conflict, "A configuration or name list changed during startup validation. Retry to check the current files.");
        return PlatformResult.Ok();
    }

    private static int? RejectedLine(string? message)
    {
        if (message is null) return null;
        var separator = message.IndexOf(", line ", StringComparison.Ordinal);
        if (separator < 0) return null;
        var number = message.AsSpan(separator + ", line ".Length);
        var end = number.IndexOf(':');
        return end > 0 && int.TryParse(number[..end], NumberStyles.None, CultureInfo.InvariantCulture, out var line) && line > 0
            ? line
            : null;
    }
}
