using System;
using System.IO;
using System.Linq;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Core.Validation;

namespace DnsCryptControl.UI.Services;

/// <summary>
/// Identifies a single eligible resolver from the saved configuration and local catalogs.
/// This describes configuration only. It does not measure live DNS traffic.
/// </summary>
public sealed class ActiveResolverReader : IActiveResolverReader
{
    private readonly string _configFilePath;
    private readonly IResolverListReader _lists;

    /// <param name="configFilePath">Defaults to <see cref="UiPaths.ConfigFile"/> (the real
    /// <c>%ProgramData%</c> path). Tests inject a temp file path.</param>
    /// <param name="lists">The local resolver catalog reader shared by the UI.</param>
    public ActiveResolverReader(string? configFilePath = null, IResolverListReader? lists = null)
    {
        _configFilePath = configFilePath ?? UiPaths.ConfigFile;
        _lists = lists ?? new ResolverListReader(_configFilePath, Path.GetDirectoryName(_configFilePath));
    }

    public ResolverListEntry? ReadPrimaryEntry()
    {
        try
        {
            if (!File.Exists(_configFilePath))
            {
                return null;
            }

            // A pathologically large config would balloon this reader's memory (StreamReader growing a
            // multi-GB string) — fail closed to null, exactly like a parse error, rather than read it.
            if (ConfigReadGuard.IsOversized(_configFilePath, out _))
            {
                return null;
            }

            var text = File.ReadAllText(_configFilePath);
            var document = TomlConfigDocument.Parse(text);
            if (!document.TryGetStringArray("server_names", out var names) || names.Count == 0 ||
                !ConfigValidator.Validate(document).IsValid)
            {
                return null;
            }

            // Static definitions follow a separate registration path in dnscrypt-proxy.
            if (!document.TryGetSubTables("static", out var staticDefinitions) ||
                staticDefinitions.Any(definition => names.Contains(definition.Name, StringComparer.OrdinalIgnoreCase)))
            {
                return null;
            }

            var selection = ServerSelectionConfig.FromDocument(document);
            var enabledPins = names.Except(selection.DisabledServerNames, StringComparer.OrdinalIgnoreCase)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (enabledPins.Count == 0 || !document.TryGetSubTables("sources", out var sources))
            {
                return null;
            }

            var snapshots = _lists.ReadAll(document);
            if (snapshots.Count != sources.Count || snapshots.Any(source =>
                    source.State != ResolverListState.Fresh ||
                    source.Parsed is null or { Truncated: true } or { WholeFileInvalid: true } ||
                    source.Parsed.ProxyWouldStopAtEntryIndex.HasValue))
            {
                return null;
            }

            var pinnedEntries = snapshots.SelectMany(source => source.Entries)
                .Where(entry => enabledPins.Contains(entry.Name)).ToArray();
            var definitions = pinnedEntries.ToLookup(entry => entry.Name, StringComparer.OrdinalIgnoreCase);
            if (enabledPins.Any(name => definitions[name].Count() != 1))
            {
                return null;
            }

            var candidates = ServerSelection.Evaluate(pinnedEntries, selection).Evaluations
                .Where(entry => entry.IsIncludedServer || entry.Verdict == SelectionVerdict.Nondeterministic)
                .ToArray();
            return candidates is [var candidate] && candidate.IsIncludedServer ? candidate.Entry : null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }
}
