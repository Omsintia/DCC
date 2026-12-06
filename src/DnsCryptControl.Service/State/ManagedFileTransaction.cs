using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.State;

internal enum ManagedTransactionPhase { None, Staged, Applying, Restarting, Restoring, Applied, Restored, RestoredUnverified }

internal sealed record ManagedTransactionStatus(
    [property: JsonRequired] ManagedTransactionPhase Phase,
    [property: JsonRequired] Guid? OperationId,
    [property: JsonRequired] string? RequestDigest,
    [property: JsonRequired] bool? WasRunning,
    [property: JsonRequired] bool StopRequested,
    string? ResultBaseSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool VerifyPresetRoute = false);

internal sealed class ManagedFileTransaction
{
    private readonly ManagedTransactionStorage _storage;
    private readonly object _gate = new();

    public ManagedFileTransaction(ProtectedPaths paths) => _storage = new(paths);

    public PlatformResult<ManagedTransactionStatus> Inspect() => Read(doc => doc.Status);
    public PlatformResult<ManagedTransactionStatus> LatestResult() => Read(doc =>
        doc.Status.OperationId.HasValue ? doc.Status : doc.History.LastOrDefault() ?? ManagedTransactionDocument.EmptyStatus);
    public PlatformResult<string?> ReadOriginalConfig() => Read(doc =>
    {
        var config = doc.Files.Find(file => file.Kind is null);
        var bytes = config is null ? _storage.ReadLive(null) : _storage.VerifiedOriginal(config);
        if (bytes is null) return null;
        using var stream = new MemoryStream(bytes, writable: false);
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    });

    public PlatformResult<ManagedTransactionStatus> Find(Guid operationId) => Read(doc =>
        doc.Status.OperationId == operationId ? doc.Status :
        doc.History.Find(status => status.OperationId == operationId) ?? ManagedTransactionDocument.EmptyStatus);

    // A null kind is the fixed TOML path. The caller serializes prepare, publish and finish
    // together with apply/restart using the store lock.
    public PlatformResult PrepareWrite(RuleFileKind? kind, ReadOnlyMemory<byte> candidate, bool? wasRunning = null,
        ManagedPublicationId? publication = null) => Change(doc =>
    {
        if (candidate.Length > ManagedTransactionStorage.MaxFileBytes || (kind.HasValue && !Enum.IsDefined(kind.Value)))
            throw new ArgumentException("Invalid managed file target or length.");
        Require(kind is not null || doc.Status.Phase == ManagedTransactionPhase.Applying,
            "A configuration write must belong to a pending apply.");
        if (doc.Status.Phase is ManagedTransactionPhase.Restoring or ManagedTransactionPhase.Restarting ||
            (doc.Status.Phase == ManagedTransactionPhase.Applying && kind is not null))
            throw new ManagedFileConflict("An apply or recovery is in progress.");
        if (doc.Status.Phase == ManagedTransactionPhase.Staged && ReconcileFiles(doc, explicitRequest: true))
            _storage.Save(doc);
        if (doc.Status.Phase == ManagedTransactionPhase.None || ManagedTransactionStorage.IsTerminal(doc.Status.Phase))
            doc.Status = new(ManagedTransactionPhase.Staged, null, null, wasRunning, false);

        var entry = doc.Files.Find(file => file.Kind == kind);
        if (entry is null)
        {
            entry = CaptureOriginal(kind);
            doc.Files.Add(entry);
        }
        else
        {
            Require(entry.Pending is null, "A managed write is already prepared.");
            _storage.CheckSnapshot(entry);
            Require(_storage.LiveHash(kind) == entry.Current, Changed(kind));
        }
        entry.Pending = Convert.ToHexString(SHA256.HashData(candidate.Span));
        entry.Publication = publication;
        _storage.Save(doc);
    });

    public PlatformResult<string?> PreparedBase(RuleFileKind? kind) => Read(doc => PendingEntry(doc, kind).Current);

    public PlatformResult VerifyBeforePublish(RuleFileKind? kind) => Change(doc =>
    {
        var entry = PendingEntry(doc, kind);
        Require(_storage.LiveHash(kind) == entry.Current, Changed(kind));
    });

    public PlatformResult FinishWrite(RuleFileKind? kind, bool writeSucceeded, bool publicationConflict = false) => Change(doc =>
    {
        var entry = PendingEntry(doc, kind);
        var actual = _storage.LiveHash(kind);
        _storage.VerifyDisplacement(entry, actual, writeSucceeded);
        if (publicationConflict && doc.Status.Phase == ManagedTransactionPhase.Staged && actual != entry.Current && actual != entry.Pending)
        {
            doc.Files.Remove(entry);
            if (doc.Files.Count == 0) doc.Status = ManagedTransactionDocument.EmptyStatus;
            _storage.Save(doc);
            _storage.CleanSnapshots([entry]);
            return;
        }
        Require(actual == entry.Pending || (!writeSucceeded && actual == entry.Current), Changed(kind));
        entry.Current = actual;
        entry.Pending = null;
        entry.Publication = null;
        _storage.Save(doc);
    });

    public PlatformResult ReconcileStaged() => Change(doc =>
    {
        if (doc.Status.Phase == ManagedTransactionPhase.Staged && ReconcileFiles(doc, explicitRequest: false))
            _storage.Save(doc);
    });

    public PlatformResult BeginApply(Guid operationId, string requestDigest, bool wasRunning,
        string? expectedBaseSha256 = null, bool verifyPresetRoute = false) => Change(doc =>
    {
        if (operationId == Guid.Empty || !ManagedTransactionStorage.IsDigest(requestDigest) ||
            (expectedBaseSha256 is not null && !ManagedTransactionStorage.IsDigest(expectedBaseSha256)))
            throw new ArgumentException("Invalid apply operation identity.");
        if (doc.Status.OperationId == operationId || doc.History.Exists(item => item.OperationId == operationId))
            throw new ManagedFileConflict("This apply operation ID has already been used.");
        Require(doc.Status.Phase is ManagedTransactionPhase.Staged or ManagedTransactionPhase.None || ManagedTransactionStorage.IsTerminal(doc.Status.Phase),
            "An earlier apply still needs reconciliation.");
        if (expectedBaseSha256 is not null)
            Require(string.Equals(_storage.LiveHash(null), expectedBaseSha256, StringComparison.OrdinalIgnoreCase), Changed(null));
        if (doc.Status.Phase == ManagedTransactionPhase.Staged)
            ReconcileFiles(doc, explicitRequest: true);
        // Persist the original configuration together with the Applying phase. Even a crash
        // before the first candidate write must keep a later administrator edit out of recovery.
        if (!doc.Files.Exists(file => file.Kind is null))
            doc.Files.Add(CaptureOriginal(null, expectedBaseSha256));
        CheckFiles(doc, originals: false);
        doc.Status = new(ManagedTransactionPhase.Applying, operationId, requestDigest, wasRunning, false,
            VerifyPresetRoute: verifyPresetRoute);
        _storage.Save(doc);
    });

    private ManagedFileEntry CaptureOriginal(RuleFileKind? kind, string? expected = null)
    {
        var bytes = _storage.ReadLive(kind);
        var hash = Hash(bytes);
        Require(expected is null || string.Equals(hash, expected, StringComparison.OrdinalIgnoreCase), Changed(kind));
        if (bytes is not null)
            _storage.Snapshot(kind, bytes);
        return new ManagedFileEntry { Kind = kind, Original = hash, Current = hash, Pending = null };
    }

    public PlatformResult CheckCandidates() => Change(doc => CheckFiles(doc, originals: false));

    public PlatformResult MarkRestarting(Guid operationId) => Change(doc =>
    {
        Require(doc.Status.OperationId == operationId && doc.Status.Phase == ManagedTransactionPhase.Applying,
            "The operation is not awaiting restart.");
        Require(!doc.Status.StopRequested, "A deliberate stop superseded the pending restart.");
        CheckFiles(doc, originals: false);
        doc.Status = doc.Status with { Phase = ManagedTransactionPhase.Restarting };
        _storage.Save(doc);
    });

    public PlatformResult RecordStop() => Change(doc =>
    {
        if (!doc.Status.StopRequested && doc.Status.Phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring)
        {
            doc.Status = doc.Status with { StopRequested = true };
            _storage.Save(doc);
        }
    });

    public PlatformResult Restore() => Change(doc =>
    {
        Require(doc.Status.Phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring,
            "There is no apply operation to restore.");
        // Check the entire set before changing any live file. Each replacement rechecks its
        // target again at publish time. Persist Restoring first so interrupted recovery resumes.
        foreach (var entry in doc.Files)
        {
            _storage.CheckSnapshot(entry);
            _storage.VerifyRestoreDisplacement(entry, doc.Status.OperationId!.Value);
            CheckRestorable(entry);
        }
        if (doc.Status.Phase != ManagedTransactionPhase.Restoring)
        {
            doc.Status = doc.Status with { Phase = ManagedTransactionPhase.Restoring };
            _storage.Save(doc);
        }
        // Restore rule bodies first; publish their old TOML wiring last.
        foreach (var entry in doc.Files.OrderBy(file => file.Kind is null))
        {
            if (CheckRestorable(entry) != entry.Original)
                _storage.Restore(entry, doc.Status.OperationId!.Value, () => CheckRestorable(entry));
        }
        CheckFiles(doc, originals: true);
    });

    public PlatformResult Complete(Guid operationId, ManagedTransactionPhase outcome) => Change(doc =>
    {
        Require(operationId != Guid.Empty && doc.Status.OperationId == operationId, "The apply operation ID has changed.");
        Require(ManagedTransactionStorage.IsTerminal(outcome), "Invalid completion phase.");
        if (outcome == doc.Status.Phase)
            return;
        Require(outcome != ManagedTransactionPhase.Applied || !doc.Status.StopRequested,
            "A deliberately stopped operation cannot be acknowledged as applied.");
        Require(outcome == ManagedTransactionPhase.Applied ? doc.Status.Phase == ManagedTransactionPhase.Restarting : doc.Status.Phase == ManagedTransactionPhase.Restoring,
            "The apply operation is not ready for completion.");
        CheckFiles(doc, originals: outcome != ManagedTransactionPhase.Applied);
        var config = doc.Files.Find(file => file.Kind is null);
        string? resultBase = config is null ? _storage.LiveHash(null) :
            outcome == ManagedTransactionPhase.Applied ? config.Current : config.Original;
        var completedFiles = doc.Files.ToArray();
        doc.Files.Clear();
        doc.Status = doc.Status with { Phase = outcome, ResultBaseSha256 = resultBase?.ToLowerInvariant() };
        doc.History.Add(doc.Status);
        if (doc.History.Count > ManagedTransactionStorage.MaxHistory)
            doc.History.RemoveAt(0);
        _storage.Save(doc); // Disarm before deleting any snapshot.
        _storage.CleanSnapshots(completedFiles, operationId);
    });

    private bool ReconcileFiles(ManagedTransactionDocument doc, bool explicitRequest)
    {
        bool changed = false;
        var retired = new List<ManagedFileEntry>();
        foreach (var entry in doc.Files)
        {
            if (!explicitRequest && entry.Pending is null)
                continue;
            var actual = _storage.LiveHash(entry.Kind);
            _storage.VerifyDisplacement(entry, actual, acknowledged: false);
            if (actual != entry.Current && (entry.Pending is null || actual != entry.Pending))
            {
                Require(explicitRequest, Changed(entry.Kind));
                retired.Add(entry);
                continue;
            }
            if (entry.Pending is null)
                continue;
            entry.Current = actual;
            entry.Pending = null;
            entry.Publication = null;
            changed = true;
        }
        if (retired.Count > 0)
        {
            // Before apply, unsubmitted snapshots cannot take precedence over a later admin edit.
            // Disarm only those entries, then ask for a fresh request based on the preserved file.
            doc.Files.RemoveAll(retired.Contains);
            if (doc.Files.Count == 0)
                doc.Status = ManagedTransactionDocument.EmptyStatus;
            _storage.Save(doc);
            _storage.CleanSnapshots(retired.ToArray());
            throw new ManagedFileConflict("A staged managed file changed outside the pending edits. Its contents were preserved. Reload and review before retrying.");
        }
        return changed;
    }

    private string? CheckRestorable(ManagedFileEntry entry)
    {
        var actual = _storage.LiveHash(entry.Kind);
        _storage.VerifyDisplacement(entry, actual, acknowledged: false);
        Require(actual == entry.Original || actual == entry.Current || (entry.Pending is not null && actual == entry.Pending), Changed(entry.Kind));
        return actual;
    }

    private void CheckFiles(ManagedTransactionDocument doc, bool originals)
    {
        foreach (var entry in doc.Files)
        {
            _storage.CheckSnapshot(entry);
            if (originals)
                _storage.VerifyRestoreDisplacement(entry, doc.Status.OperationId!.Value);
            Require(originals || entry.Pending is null, "A managed write is still unconfirmed.");
            Require(_storage.LiveHash(entry.Kind) == (originals ? entry.Original : entry.Current), Changed(entry.Kind));
        }
    }

    private static ManagedFileEntry PendingEntry(ManagedTransactionDocument doc, RuleFileKind? kind) =>
        doc.Files.Find(file => file.Kind == kind && file.Pending is not null) ?? throw new ManagedFileConflict("No matching managed write is prepared.");

    private static string Changed(RuleFileKind? kind) => $"The managed {kind?.ToString() ?? "configuration"} file changed. Its current contents have been preserved.";
    internal static string? Hash(byte[]? bytes) => bytes is null ? null : Convert.ToHexString(SHA256.HashData(bytes));
    private static void Require(bool condition, string message)
    {
        if (!condition) throw new ManagedFileConflict(message);
    }

    private PlatformResult Change(Action<ManagedTransactionDocument> action)
    {
        var result = Read(doc => { action(doc); return true; });
        return result.Success ? PlatformResult.Ok() : PlatformResult.Fail(result.Error, result.Message!);
    }

    private PlatformResult<T> Read<T>(Func<ManagedTransactionDocument, T> action)
    {
        lock (_gate)
        {
            try { return PlatformResult<T>.Ok(action(_storage.Load())); }
            catch (ManagedFileConflict ex) { return PlatformResult<T>.Fail(PlatformErrorKind.Conflict, ex.Message); }
            catch (ArgumentException ex) { return PlatformResult<T>.Fail(PlatformErrorKind.InvalidArgument, ex.Message); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException)
            {
                // Parsing errors can contain text copied from the journal; keep notices free of file contents.
                return PlatformResult<T>.Fail(PlatformErrorKind.OperationFailed, "The managed rollback record or its files could not be safely verified or written.");
            }
        }
    }
}

internal sealed class ManagedFileConflict(string message) : IOException(message);
