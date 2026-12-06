using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;

namespace DnsCryptControl.UI.Services;

/// <summary>
/// Reads the proxy's cached resolver/relay lists from <c>%ProgramData%\DnsCryptControl</c>,
/// discovering the sources (<c>cache_file</c> + <c>prefix</c>) from the on-disk config so list
/// names are never hardcoded. Opens with <c>FileShare.ReadWrite | FileShare.Delete</c> so a read
/// never fails just because the proxy is rewriting the cache mid-refresh. Fail-closed: any error
/// becomes a typed <see cref="ResolverListState"/>, never a throw.
/// </summary>
public sealed class ResolverListReader : IResolverListReader
{
    private readonly string _configFilePath;
    private readonly string _programDataDir;
    private readonly string _bundledSnapshotDir;
    private readonly Dictionary<string, (string Text, ResolverListSnapshot Snapshot)> _cache = new(StringComparer.OrdinalIgnoreCase);

    /// <param name="configFilePath">The dnscrypt-proxy.toml to read sources from (defaults to the real path).</param>
    /// <param name="programDataDir">The directory the proxy writes caches into (defaults to <see cref="UiPaths.ProgramDataDir"/>).</param>
    /// <param name="bundledSnapshotDir">The shipped offline snapshot directory (defaults to <see cref="UiPaths.BundledSnapshotDir"/>).</param>
    public ResolverListReader(string? configFilePath = null, string? programDataDir = null, string? bundledSnapshotDir = null)
    {
        _configFilePath = configFilePath ?? UiPaths.ConfigFile;
        _programDataDir = programDataDir ?? UiPaths.ProgramDataDir;
        _bundledSnapshotDir = bundledSnapshotDir ?? UiPaths.BundledSnapshotDir;
    }

    public IReadOnlyList<ResolverListSnapshot> ReadAll()
    {
        var configText = TryReadAllText(_configFilePath);
        if (configText is null) return Array.Empty<ResolverListSnapshot>();

        return ReadAll(TomlConfigDocument.Parse(configText));
    }

    public IReadOnlyList<ResolverListSnapshot> ReadAll(TomlConfigDocument document)
    {
        if (document.HasErrors || !document.TryGetSubTables("sources", out var sources))
            return Array.Empty<ResolverListSnapshot>();

        var snapshots = new List<ResolverListSnapshot>(sources.Count);
        foreach (var source in sources)
        {
            if (!source.TryGetString("cache_file", out var cacheFile) || string.IsNullOrEmpty(cacheFile))
                continue; // a source with no cache_file has nothing to read
            var prefix = source.TryGetString("prefix", out var p) && p is not null ? p : "";
            snapshots.Add(ReadSource(source.Name, cacheFile, prefix));
        }
        return snapshots;
    }

    private ResolverListSnapshot ReadSource(string sourceName, string cacheFileName, string prefix)
    {
        // Resolve the cache path relative to the proxy's config dir (bare filename only — CWE-22 guard).
        var cachePath = UiPaths.ResolveCacheFile(cacheFileName, _programDataDir);
        if (cachePath is not null && File.Exists(cachePath))
        {
            return ReadSnapshot(cachePath, sourceName, prefix, ResolverListState.Fresh);
        }

        // No cache file — fall back to the bundled snapshot (F21) if one shipped.
        var bundledPath = UiPaths.ResolveCacheFile(cacheFileName, _bundledSnapshotDir);
        if (bundledPath is not null && File.Exists(bundledPath))
        {
            var snapshot = ReadSnapshot(bundledPath, sourceName, prefix, ResolverListState.Bundled);
            if (snapshot.State == ResolverListState.Bundled) return snapshot;
        }

        return new ResolverListSnapshot(sourceName, prefix, ResolverListState.Missing, null, null);
    }

    private ResolverListSnapshot ReadSnapshot(string path, string name, string prefix, ResolverListState state)
    {
        // Reuse parsing on Dashboard polls. Verify the text through the open file each time:
        // a refresh can replace the stamp with one of identical length and modification time.
        lock (_cache)
        {
            try
            {
                var file = new FileInfo(path);
                var modified = new DateTimeOffset(file.LastWriteTimeUtc, TimeSpan.Zero);
                var length = file.Length;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                if (_cache.TryGetValue(path, out var cached) && cached.Snapshot.SourceName == name &&
                    cached.Snapshot.Prefix == prefix && cached.Snapshot.State == state && Matches(reader, cached.Text))
                {
                    return cached.Snapshot.LastCheckedUtc == modified ? cached.Snapshot : cached.Snapshot with { LastCheckedUtc = modified };
                }
                stream.Position = 0;
                using var fresh = new StreamReader(stream, leaveOpen: true);
                var text = ReadBounded(fresh);
                var parsed = ResolverListParser.Parse(text, prefix);
                var snapshot = new ResolverListSnapshot(name, prefix, parsed.WholeFileInvalid ? ResolverListState.ParseFailed : state, modified, parsed);
                file.Refresh();
                if (file.Exists && file.Length == length && file.LastWriteTimeUtc == modified.UtcDateTime)
                {
                    _cache.Remove(path);
                    if (_cache.Count >= 64 || _cache.Values.Sum(v => v.Text.Length) + text.Length > 2 * ResolverListParser.MaxFileChars) _cache.Clear();
                    _cache[path] = (text, snapshot);
                    return snapshot;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            _cache.Remove(path);
            return new ResolverListSnapshot(name, prefix, ResolverListState.Unreadable, null, null);
        }
    }

    private static string? TryReadAllText(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            // A pathologically large config would balloon this reader (ReadAllText grows a multi-GB
            // string) — fail closed to null so the list panel renders empty rather than OOM-ing the UI.
            if (ConfigReadGuard.IsOversized(path, out _)) return null;
            return File.ReadAllText(path);
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static bool Matches(StreamReader reader, string expected)
    {
        Span<char> buffer = stackalloc char[2048];
        int pos = 0;
        while (pos < expected.Length)
        {
            int n = reader.Read(buffer[..Math.Min(buffer.Length, expected.Length - pos)]);
            if (n == 0 || !expected.AsSpan(pos, n).SequenceEqual(buffer[..n])) return false;
            pos += n;
        }
        return pos > ResolverListParser.MaxFileChars || reader.Peek() == -1;
    }

    private static string ReadBounded(StreamReader reader)
    {
        var result = new StringBuilder();
        Span<char> buffer = stackalloc char[2048];
        while (result.Length <= ResolverListParser.MaxFileChars)
        {
            int n = reader.Read(buffer[..Math.Min(buffer.Length, ResolverListParser.MaxFileChars + 1 - result.Length)]);
            if (n == 0) break;
            result.Append(buffer[..n]);
        }
        return result.ToString();
    }
}
