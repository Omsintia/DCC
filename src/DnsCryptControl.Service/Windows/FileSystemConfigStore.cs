using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Core.Rules;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;

namespace DnsCryptControl.Service.Windows;

/// <summary>
/// Real IConfigStore: writes dnscrypt-proxy's config + rule files into the protected dir
/// with recoverable replacement. Explicit apply operations and managed rule uploads also record
/// their original bytes before publishing, for recovery after a rejected restart.
/// Every path is SafePath-confined to the base dir, and the directory/file ACLs are tightened
/// to SYSTEM/Admins-write before content is written (CWE-276).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class FileSystemConfigStore : IConfigStore
{
    private readonly ProtectedPaths _paths;
    private readonly object _configWriteLock = new();
    private readonly ManagedFileTransaction _transaction;
    private static readonly UTF8Encoding FileEncoding = new(false, true);
    private readonly Func<RuleFileKind, string, TomlConfigDocument, PlatformResult> _checkNameList;
    private readonly Action<string, string, string?>? _publish;
    private Action<bool>? _queryCaptureChanged;

    public FileSystemConfigStore(ProtectedPaths paths) : this(paths, new NameListPreflight(paths).Check) { }

    internal FileSystemConfigStore(ProtectedPaths paths, Func<RuleFileKind, string, TomlConfigDocument, PlatformResult> checkNameList,
        Action<string, string, string?>? publish = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
        _transaction = new ManagedFileTransaction(paths);
        _checkNameList = checkNameList;
        _publish = publish;
    }

    public PlatformResult<string> ReadConfig()
    {
        lock (_configWriteLock)
        {
            try
            {
                ManagedFileReplacement.RecoverFile(_paths.ConfigFile);
                if (!File.Exists(_paths.ConfigFile))
                    return PlatformResult<string>.Fail(PlatformErrorKind.NotFound, "config not found");
                ManagedFilePermissions.VerifyTrustedDirectory(_paths.BaseDir);
                _ = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ConfigFile);
                return PlatformResult<string>.Ok(File.ReadAllText(_paths.ConfigFile));
            }
            catch (IOException ex) { return PlatformResult<string>.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
            catch (UnauthorizedAccessException ex) { return PlatformResult<string>.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        }
    }

    internal void ObserveQueryCapture(Action<bool> observer)
    {
        lock (_configWriteLock)
        {
            _queryCaptureChanged = observer;
            ReportQueryCaptureState();
        }
    }

    // Called with _configWriteLock held. Read the authoritative file even on failure since
    // publishing the file and recording the apply journal are separate operations.
    private void ReportQueryCaptureState()
    {
        if (_queryCaptureChanged is not { } observer) return;
        TomlConfigDocument doc;
        try
        {
            ManagedTransactionStorage.CheckPath(_paths.ConfigFile);
            doc = TomlConfigDocument.Parse(ReadManagedText(_paths.ConfigFile));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            observer(false);
            return;
        }
        observer(!doc.HasErrors && doc.TryGetString("query_log.file", out var file)
            && !string.IsNullOrWhiteSpace(file));
    }

    public PlatformResult WriteConfig(string tomlText)
    {
        ArgumentNullException.ThrowIfNull(tomlText);
        lock (_configWriteLock)
        {
            var writable = AllowUnrelatedWrite();
            if (writable.Success) writable = CheckEasyCryptEdit(tomlText);
            return writable.Success ? WriteCheckedConfig(tomlText) : writable;
        }
    }

    public PlatformResult WriteConfigIfBaseMatches(string tomlText, string expectedBaseSha256)
    {
        ArgumentNullException.ThrowIfNull(tomlText);
        ArgumentNullException.ThrowIfNull(expectedBaseSha256);
        lock (_configWriteLock)
        {
            var basis = CheckConfigBase(expectedBaseSha256);
            if (!basis.Success) return basis;
            var writable = AllowUnrelatedWrite();
            if (writable.Success) writable = CheckEasyCryptEdit(tomlText);
            return writable.Success ? WriteCheckedConfig(tomlText, expectedBaseSha256: expectedBaseSha256) : writable;
        }
    }

    private PlatformResult AllowUnrelatedWrite()
    {
        var status = _transaction.Inspect();
        if (!status.Success || status.Value is null)
            return PlatformResult.Fail(status.Error, status.Message ?? "Cannot read the pending apply.");
        return status.Value.Phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring
            ? PlatformResult.Fail(PlatformErrorKind.Conflict, "A previous configuration apply is still being reconciled.")
            : PlatformResult.Ok();
    }

    private PlatformResult CheckEasyCryptEdit(string candidate)
    {
        try { return EasyCryptConfigPolicy.CheckEdit(ReadConfigForRuleEdit(), candidate, false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
    }

    internal PlatformResult WithOfficialProxyUpgrade(Func<PlatformResult> upgrade)
    {
        lock (_configWriteLock)
        {
            try
            {
                var preflight = AllowUnrelatedWrite();
                if (!preflight.Success) return preflight;
                var doc = TomlConfigDocument.Parse(ReadConfigForRuleEdit());
                if (doc.GetRaw(EasyCryptEngineStatus.ModeKey) is not null)
                    return PlatformResult.Fail(PlatformErrorKind.InvalidArgument,
                        "Switch away from the Easy Crypt post-quantum profile before installing a stock proxy.");
                return upgrade();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        }
    }

    internal PlatformResult WithRecordedStop(Func<PlatformResult> stop)
    {
        lock (_configWriteLock)
        {
            if (_transactionLaunch) return stop();
            var recorded = _transaction.RecordStop();
            // Stopping the proxy must remain available even when its journal is unreadable.
            var stopped = stop();
            if (!stopped.Success || recorded.Success) return stopped;
            return PlatformResult.Fail(recorded.Error, $"The proxy stopped, but the stop request could not be recorded: {recorded.Message}");
        }
    }

    private PlatformResult CheckConfigBase(string expectedBaseSha256)
    {
        // A malformed sha is a caller bug, not a concurrency event — InvalidArgument
        // (→ ValidationFailed on the wire), never a misleading Conflict.
        if (!IsSha256Hex(expectedBaseSha256))
        {
            return PlatformResult.Fail(
                PlatformErrorKind.InvalidArgument,
                "expectedBaseSha256 must be a 64-character hex SHA-256");
        }

        string currentSha;
        try
        {
            ManagedFileReplacement.RecoverFile(_paths.ConfigFile);
            if (!File.Exists(_paths.ConfigFile))
            {
                return PlatformResult.Fail(
                    PlatformErrorKind.Conflict,
                    $"config file missing — reload before saving: {Path.GetFileName(_paths.ConfigFile)}");
            }
            // IC-9: hash the exact current on-disk BYTES (never a re-encoded string), so
            // BOM/encoding differences can never produce a false match or false conflict.
            using var current = File.OpenRead(_paths.ConfigFile);
            currentSha = Convert.ToHexString(SHA256.HashData(current)).ToLowerInvariant();
        }
        catch (IOException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        catch (UnauthorizedAccessException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }

        // IC-9: lowercase-normalize the caller's hex, then ordinal compare.
        if (!string.Equals(currentSha, expectedBaseSha256.ToLowerInvariant(), StringComparison.Ordinal))
        {
            // IC-10: the UI shows this verbatim.
            return PlatformResult.Fail(
                PlatformErrorKind.Conflict,
                "config file changed on disk since it was loaded — reload before saving");
        }

        return PlatformResult.Ok();
    }

    private PlatformResult WriteCheckedConfig(string tomlText, Func<PlatformResult>? beforeCommit = null,
        bool recordForApply = false, string? expectedBaseSha256 = null)
    {
        try
        {
            var doc = TomlConfigDocument.Parse(tomlText);
            var managedPath = _paths.RuleFilePath(RuleFileKind.Forwarding);
            if (UsesManagedForwarding(doc, managedPath))
            {
                var rules = ReadManagedText(managedPath);
                var check = ValidateForwarding(rules, HasMainProxy(doc));
                if (!check.Success) return check;
            }
            var cloakPath = _paths.RuleFilePath(RuleFileKind.Cloaking);
            if (UsesManagedFile(doc, "cloaking_rules", cloakPath))
            {
                var text = ReadManagedText(cloakPath);
                if (text.Contains(".arpa", StringComparison.OrdinalIgnoreCase))
                {
                    var check = ValidateCloak(text, doc);
                    if (!check.Success) return check;
                }
            }
            var checkedLists = new List<(string Path, string Text)>();
            foreach (var kind in NameListKinds)
            {
                var path = _paths.RuleFilePath(kind);
                if (!UsesManagedNameList(doc, path)) continue;
                var text = ReadManagedText(path, preserveNameListBytes: true);
                if (!NameRuleFile.ContainsRegexDirective(text)) continue;
                var check = _checkNameList(kind, text, doc);
                if (!check.Success) return check;
                checkedLists.Add((path, text));
            }
            foreach (var list in checkedLists)
                if (!string.Equals(list.Text, ReadManagedText(list.Path, preserveNameListBytes: true), StringComparison.Ordinal))
                    return PlatformResult.Fail(PlatformErrorKind.Conflict, "A name list changed during validation. Reload before saving.");
            Func<PlatformResult>? verifyBase = expectedBaseSha256 is null ? null : () => CheckConfigBase(expectedBaseSha256);
            if (beforeCommit?.Invoke() is { Success: false } conflict) return conflict;
            var bytes = FileEncoding.GetBytes(tomlText);
            var written = recordForApply
                ? WriteTransactionFile(null, bytes, verifyBase)
                : AtomicWriteCore(_paths.ConfigFile, bytes, verifyBase, expectedBaseSha256 is null ? null :
                    new ManagedPublicationBasis(ManagedPublicationId.New(), expectedBaseSha256));
            ReportQueryCaptureState();
            return written;
        }
        catch (ArgumentException ex) { return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, ex.Message); }
        catch (IOException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        catch (UnauthorizedAccessException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
    }

    public PlatformResult WriteRuleFile(RuleFileKind kind, string content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (!System.Enum.IsDefined(kind))
            return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "unknown rule-file kind");
        try
        {
            var path = _paths.RuleFilePath(kind);
            lock (_configWriteLock)
            {
                if (kind is RuleFileKind.BlockedNames or RuleFileKind.AllowedNames)
                {
                    if (NameRuleFile.ContainsRegexDirective(content))
                    {
                        var current = ReadConfigForRuleEdit();
                        var doc = TomlConfigDocument.Parse(current);
                        var check = _checkNameList(kind, content, doc);
                        if (!check.Success) return check;
                        if (ReadConfigForRuleEdit() != current)
                            return PlatformResult.Fail(PlatformErrorKind.Conflict, "The configuration changed during rule validation. Reload before saving.");
                    }
                }
                else if (kind == RuleFileKind.Cloaking)
                {
                    if (content.Contains(".arpa", StringComparison.OrdinalIgnoreCase))
                    {
                        var doc = TomlConfigDocument.Parse(ReadConfigForRuleEdit());
                        if (UsesManagedFile(doc, "cloaking_rules", path))
                        {
                            var check = ValidateCloak(content, doc);
                            if (!check.Success) return check;
                        }
                    }
                }
                else if (kind == RuleFileKind.Forwarding)
                {
                    var check = CheckForwardingEdit(path, content);
                    if (!check.Success) return check;
                }
                return WriteTransactionFile(kind, FileEncoding.GetBytes(content));
            }
        }
        catch (ArgumentException ex)
        {
            return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, ex.Message);
        }
        catch (IOException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        catch (UnauthorizedAccessException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
    }

    private static readonly RuleFileKind[] NameListKinds = { RuleFileKind.BlockedNames, RuleFileKind.AllowedNames };
    private static readonly string[] NameListKeys =
    {
        "blocked_names.blocked_names_file", "allowed_names.allowed_names_file",
        "blacklist.blacklist_file", "whitelist.whitelist_file",
    };

    // Never open a path obtained from TOML under the helper's identity. Compare against
    // the two fixed managed filenames, including when a blocklist is reused as an allowlist.
    private bool UsesManagedNameList(TomlConfigDocument doc, string path) =>
        NameListKeys.Any(key => UsesManagedFile(doc, key, path));

    private bool UsesManagedFile(TomlConfigDocument doc, string key, string path) =>
        doc.TryGetString(key, out var configured) && SafePath.IsManagedPath(configured, _paths.BaseDir, path);

    private string ReadConfigForRuleEdit()
    {
        try { return ReadManagedText(_paths.ConfigFile); }
        catch (FileNotFoundException) { return string.Empty; }
        catch (DirectoryNotFoundException) { return string.Empty; }
    }

    private static PlatformResult ValidateCloak(string text, TomlConfigDocument doc)
    {
        bool createPtr = doc.TryGetBool("cloak_ptr", out var enabled) && enabled;
        var finding = CloakRuleFile.Parse(text, createPtr).Findings.FirstOrDefault(f => f.Severity == RuleLintSeverity.Error);
        return finding is null ? PlatformResult.Ok()
            : PlatformResult.Fail(PlatformErrorKind.InvalidArgument, $"Cloaking line {finding.LineNumber}: {finding.Message}");
    }

    private PlatformResult CheckForwardingEdit(string path, string content)
    {
        // Plain rules, including an edit that removes a broken directive, can always
        // be saved regardless of whether a proxy or a configuration file exists.
        var withoutProxy = ValidateForwarding(content, hasMainProxy: false);
        if (withoutProxy.Success) return withoutProxy;
        try
        {
            var doc = TomlConfigDocument.Parse(ReadManagedText(_paths.ConfigFile));
            if (doc.HasErrors)
                return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "Repair the TOML configuration before saving proxied forwarding rules.");
            if (UsesManagedForwarding(doc, path) && !HasMainProxy(doc)) return withoutProxy;
        }
        catch (FileNotFoundException) { /* New configuration, list is staged. */ }
        catch (DirectoryNotFoundException) { /* Fresh installation. */ }
        // A staged list can use the directive before a main proxy is configured.
        return ValidateForwarding(content, hasMainProxy: true);
    }

    // Compare paths lexically. Only open the fixed path supplied by ProtectedPaths.
    private bool UsesManagedForwarding(TomlConfigDocument doc, string managedPath) =>
        UsesManagedFile(doc, "forwarding_rules", managedPath);

    private static bool HasMainProxy(TomlConfigDocument doc) =>
        doc.TryGetString("proxy", out var proxy) && !string.IsNullOrWhiteSpace(proxy);

    private static PlatformResult ValidateForwarding(string rules, bool hasMainProxy) =>
        ForwardRuleFile.ValidateProxyRules(rules, hasMainProxy) is { } finding
            ? PlatformResult.Fail(PlatformErrorKind.InvalidArgument, $"Forwarding rules, line {finding.LineNumber}: {finding.Message}")
            : PlatformResult.Ok();

    private static string ReadManagedText(string path, bool preserveNameListBytes = false)
    {
        ManagedFileReplacement.RecoverFile(path);
        _ = ManagedFilePermissions.ReadTrustedFileAccess(path);
        using var stream = File.OpenRead(path);
        if (stream.Length > 2L * IpcSerializer.MaxBytes)
            throw new IOException($"{Path.GetFileName(path)} is too large to validate.");
        using var reader = preserveNameListBytes
            ? new StreamReader(stream, new System.Text.UTF8Encoding(false), detectEncodingFromByteOrderMarks: false)
            : new StreamReader(stream);
        return reader.ReadToEnd();
    }

    /// <summary>The fixed set of bundled ODoH source-cache assets, embedded in THIS assembly
    /// (see the .csproj EmbeddedResource entries with matching LogicalNames). The logical name
    /// is also the target filename in the base dir. The .md files carry the resolver stamps; the
    /// .minisig files are their detached signatures — the proxy verifies each .md against the
    /// pinned minisign key on load, so these bytes must be placed EXACTLY as shipped.</summary>
    private static readonly string[] OdohCacheAssetNames =
    {
        "odoh-servers.md",
        "odoh-servers.md.minisig",
        "odoh-relays.md",
        "odoh-relays.md.minisig",
    };

    /// <summary>The bundled default source-cache assets (fresh-install brick fix), embedded in THIS
    /// assembly exactly like <see cref="OdohCacheAssetNames"/>: LogicalName = target filename, bytes
    /// placed EXACTLY as shipped so the detached .minisig verifies against the pinned key.</summary>
    private static readonly string[] DefaultListCacheAssetNames =
    {
        "public-resolvers.md",
        "public-resolvers.md.minisig",
    };

    // DNSCrypt anonymization relays live in a SEPARATE list (relays.md) — they are NOT in
    // public-resolvers.md — so anonymized DNSCrypt has NO relay to route through until this cache is
    // seeded. Seeded byte-exact + signature-verified exactly like the default list, and referenced by
    // a [sources.'relays'] entry in the shipped toml so the proxy loads it from cache (never the
    // boot-time download that would be FATAL off-53). The ODoH relays are the on-demand analogue
    // (PlaceOdohSourceCaches); this pair ships enabled so anonymized DNS works out of the box.
    private static readonly string[] RelaysCacheAssetNames =
    {
        "relays.md",
        "relays.md.minisig",
    };

    public PlatformResult EnsureDefaultSourceCaches()
    {
        // Seed-unless-VERIFIED, PER PAIR: an existing pair is kept only when the .md verifies against
        // its detached .minisig with the pinned resolver-list key — a fresher cache the proxy
        // downloaded itself always passes (the proxy pins the SAME key in the shipped config), while a
        // missing, half-missing, truncated, torn, or mismatched pair is restored whole from the
        // bundled copy. A mere existence check would preserve a corrupt pair, which is as FATAL to
        // the proxy as no cache at all — a recurring brick with no self-heal. Both the resolver list
        // AND the relays list are seeded (the relays list independently, so a valid public-resolvers
        // cache never masks a missing relays cache).
        var listResult = EnsurePairSeeded(DefaultListCacheAssetNames);
        if (!listResult.Success) return listResult;
        return EnsurePairSeeded(RelaysCacheAssetNames);
    }

    private PlatformResult EnsurePairSeeded(string[] pair)
        => PairVerifies(pair) ? PlatformResult.Ok() : PlaceEmbeddedAssets(pair);

    private bool PairVerifies(string[] pair)
    {
        try
        {
            var mdPath = SafePath.ResolveWithinBase(_paths.BaseDir, pair[0]);
            var sigPath = SafePath.ResolveWithinBase(_paths.BaseDir, pair[1]);
            if (!File.Exists(mdPath) || !File.Exists(sigPath)) return false;
            return ResolverListSignature.VerifiesWithPinnedKey(
                File.ReadAllBytes(mdPath),
                File.ReadAllText(sigPath),
                pair[0]);
        }
        catch (ArgumentException) { return false; }
        catch (IOException) { return false; }
        catch (UnauthorizedAccessException) { return false; }
    }

    public PlatformResult PlaceOdohSourceCaches() => PlaceEmbeddedAssets(OdohCacheAssetNames);

    private PlatformResult PlaceEmbeddedAssets(string[] assetNames)
    {
        foreach (var name in assetNames)
        {
            byte[] bytes;
            try
            {
                using var stream = typeof(FileSystemConfigStore).Assembly.GetManifestResourceStream(name);
                if (stream is null)
                {
                    // A missing embedded asset is a build/packaging fault, not a runtime input error —
                    // fail closed so the caller never references sources whose cache we couldn't place.
                    return PlatformResult.Fail(
                        PlatformErrorKind.OperationFailed, $"bundled cache asset missing: {name}");
                }

                using var buffer = new MemoryStream();
                stream.CopyTo(buffer);
                bytes = buffer.ToArray();
            }
            catch (IOException ex)
            {
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message);
            }

            // Byte-exact write (File.WriteAllBytes) — a re-encode would break the minisig signature.
            var write = AtomicWriteBytes(name, bytes);
            if (!write.Success)
            {
                return write;
            }
        }

        return PlatformResult.Ok();
    }

    private PlatformResult WriteTransactionFile(RuleFileKind? kind, byte[] bytes, Func<PlatformResult>? verifyBase = null)
    {
        var path = kind.HasValue ? _paths.RuleFilePath(kind.Value) : _paths.ConfigFile;
        ManagedFilePermissions.EnsureRoot(_paths.BaseDir);
        var id = ManagedPublicationId.New();
        var prepared = _transaction.PrepareWrite(kind, bytes, publication: id);
        if (!prepared.Success) return prepared;
        var basis = _transaction.PreparedBase(kind);
        if (!basis.Success) return PlatformResult.Fail(basis.Error, basis.Message!);
        var write = AtomicWriteCore(path, bytes, () =>
        {
            var current = _transaction.VerifyBeforePublish(kind);
            return current.Success && verifyBase is not null ? verifyBase() : current;
        }, new ManagedPublicationBasis(id, basis.Value));
        var recorded = _transaction.FinishWrite(kind, write.Success, publicationConflict: write.Error == PlatformErrorKind.Conflict);
        if (write.Error == PlatformErrorKind.Conflict && recorded.Error == PlatformErrorKind.Conflict) return write;
        return recorded.Success ? write : recorded;
    }

    private PlatformResult AtomicWriteBytes(string targetPath, byte[] content) =>
        AtomicWriteCore(targetPath, content);

    private PlatformResult AtomicWriteCore(string targetPath, byte[] content, Func<PlatformResult>? verify = null, ManagedPublicationBasis? basis = null)
    {
        // Defense-in-depth: confine the resolved file name to the base dir even though the
        // caller computed it from a closed enum / fixed asset name.
        string confined;
        try
        {
            confined = SafePath.ResolveWithinBase(_paths.BaseDir, Path.GetFileName(targetPath));
        }
        catch (ArgumentException ex)
        {
            return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, ex.Message);
        }

        string? ownedTemp = null;
        try
        {
            ManagedFilePermissions.EnsureRoot(_paths.BaseDir);
            ManagedFileReplacement.RecoverFile(confined);
            ManagedFilePermissions.EnsurePrivateDirectory(_paths.BackupsDir);
            var original = ManagedFilePublication.ReadFile(confined, trusted: true);
            basis ??= new(ManagedPublicationId.New(), original?.Hash);
            if (!ManagedFilePublication.SameHash(original?.Hash, basis.PreviousHash))
                return PlatformResult.Fail(PlatformErrorKind.Conflict, "The managed file changed. Reload before saving.");

            var temp = confined + "." + basis.Publication.Id.ToString("N") + ".tmp";
            FileSecurity stagedAccess;
            using (var output = ManagedFilePermissions.CreatePublicationFile(temp, original?.Security))
            {
                ownedTemp = temp;
                stagedAccess = ManagedFilePermissions.ReadTrustedFileAccess(output, temp);
                if (original is not null && !ManagedFilePermissions.SameFileAccess(original.Security, stagedAccess))
                    return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "The managed file security could not be preserved before publication.");
                output.Write(content);
                output.Flush(flushToDisk: true);
            }
            if (verify?.Invoke() is { Success: false } changed) return changed;
            string? backup = basis.PreviousHash is null ? null : ManagedFilePublication.ArchivePath(_paths, confined, basis.Publication);
            var incumbent = ManagedFilePublication.ReadFile(confined, trusted: true);
            if (!ManagedFilePublication.SameHash(incumbent?.Hash, original?.Hash) ||
                (original is not null && incumbent is not null && !ManagedFilePermissions.SameFileAccess(original.Security, incumbent.Security)))
                return PlatformResult.Fail(PlatformErrorKind.Conflict, "The managed file changed before publication. Reload before saving.");
            var candidateHash = Convert.ToHexString(SHA256.HashData(content));
            try
            {
                if (_publish is not null) _publish(temp, confined, backup);
                else ManagedFileReplacement.Publish(temp, confined, backup, original, candidateHash, stagedAccess);
            }
            catch (IOException) when (!ManagedFilePublication.SameHash(ManagedFilePublication.Fingerprint(confined), basis.PreviousHash))
            {
                return PlatformResult.Fail(PlatformErrorKind.Conflict, "The managed file was created, removed, or changed during publication. Reload before saving.");
            }
            ownedTemp = null;
            if (backup is not null)
            {
                var archived = ManagedFilePublication.CheckArchive(confined, backup, basis.PreviousHash, candidateHash, mustExist: true);
                if (!archived.Success) return archived;
            }
            var published = ManagedFilePublication.ReadFile(confined, trusted: true);
            if (published is null || !ManagedFilePublication.SameHash(published.Hash, candidateHash) ||
                !ManagedFilePermissions.SameFileAccess(stagedAccess, published.Security))
                return PlatformResult.Fail(PlatformErrorKind.Conflict, "The managed file changed again before the write could be acknowledged.");
            return PlatformResult.Ok();
        }
        catch (ManagedFileConflict ex)
        {
            return PlatformResult.Fail(PlatformErrorKind.Conflict, ex.Message);
        }
        catch (IOException ex)
        {
            return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message);
        }
        catch (UnauthorizedAccessException ex)
        {
            return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message);
        }
        finally
        {
            if (ownedTemp is not null)
            {
                try { if (!ManagedFileReplacement.HasReceipt(ownedTemp)) File.Delete(ownedTemp); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static bool IsSha256Hex(string s)
    {
        if (s.Length != 64) return false;
        foreach (var c in s)
        {
            if (!Uri.IsHexDigit(c)) return false;
        }
        return true;
    }

}
