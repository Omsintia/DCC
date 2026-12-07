using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.State;

internal sealed class ManagedFileEntry
{
    public required RuleFileKind? Kind { get; init; }
    public required string? Original { get; init; }
    public required string? Current { get; set; }
    public required string? Pending { get; set; }
    public ManagedPublicationId? Publication { get; set; }
}

internal sealed class ManagedTransactionDocument
{
    internal static readonly ManagedTransactionStatus EmptyStatus = new(ManagedTransactionPhase.None, null, null, null, false);
    public required int Version { get; init; }
    public required ManagedTransactionStatus Status { get; set; }
    public required List<ManagedFileEntry> Files { get; init; }
    public required List<ManagedTransactionStatus> History { get; init; }

    public static ManagedTransactionDocument Empty() => new() { Version = 1, Status = EmptyStatus, Files = [], History = [] };
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, UseStringEnumConverter = true)]
[JsonSerializable(typeof(ManagedTransactionDocument))]
internal sealed partial class ManagedTransactionJson : JsonSerializerContext { }

// The journal never deserializes a path. All paths are fixed below the program-data root.
internal sealed partial class ManagedTransactionStorage
{
    internal const int MaxFileBytes = 2 * IpcSerializer.MaxBytes;
    internal const int MaxHistory = 32;
    private const int MaxMetadataBytes = 64 * 1024;
    private readonly ProtectedPaths _paths;
    private readonly string _directory;
    private readonly string _manifest;

    public ManagedTransactionStorage(ProtectedPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (!Path.IsPathFullyQualified(paths.BaseDir))
            throw new ArgumentException("Managed state needs an absolute base directory.", nameof(paths));
        _paths = new ProtectedPaths(Path.GetFullPath(paths.BaseDir));
        _directory = Path.Combine(_paths.StateDir, "managed-apply");
        _manifest = Path.Combine(_directory, "journal.json");
    }

    public ManagedTransactionDocument Load()
    {
        var bytes = Read(_manifest, MaxMetadataBytes);
        if (bytes is null)
            return ManagedTransactionDocument.Empty();
        var doc = JsonSerializer.Deserialize(bytes, ManagedTransactionJson.Default.ManagedTransactionDocument);
        if (doc is null || doc.Version != 1 || doc.Status is null || doc.History is null || doc.Files is null ||
            doc.Files.Count > Enum.GetValues<RuleFileKind>().Length + 1 || doc.History.Count > MaxHistory)
            throw InvalidJournal();
        ValidateStatus(doc.Status);
        var targets = new HashSet<RuleFileKind?>();
        foreach (var entry in doc.Files)
        {
            if (entry is null || (entry.Kind.HasValue && !Enum.IsDefined(entry.Kind.Value)) || !targets.Add(entry.Kind) ||
                !OptionalHash(entry.Original) || !OptionalHash(entry.Current) || !OptionalHash(entry.Pending))
                throw InvalidJournal();
            if (entry.Publication is { } publication && (publication.Id == Guid.Empty || publication.Utc == default || entry.Pending is null))
                throw InvalidJournal();
        }
        var ids = new HashSet<Guid?>();
        foreach (var previous in doc.History)
        {
            if (previous is null || !IsTerminal(previous.Phase) || !ids.Add(previous.OperationId))
                throw InvalidJournal();
            ValidateStatus(previous);
        }
        if ((doc.Status.Phase == ManagedTransactionPhase.None || IsTerminal(doc.Status.Phase)) && doc.Files.Count != 0)
            throw InvalidJournal();
        if (doc.Status.Phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring && !targets.Contains(null))
            throw InvalidJournal();
        if (IsTerminal(doc.Status.Phase) && (doc.History.Count == 0 || doc.History[^1] != doc.Status))
            throw InvalidJournal();
        if (!IsTerminal(doc.Status.Phase) && doc.Status.OperationId is { } activeId && ids.Contains(activeId))
            throw InvalidJournal();
        return doc;
    }

    private static void ValidateStatus(ManagedTransactionStatus status)
    {
        if (!Enum.IsDefined(status.Phase))
            throw InvalidJournal();
        if (status.ResultBaseSha256 is not null && (!IsTerminal(status.Phase) || !IsDigest(status.ResultBaseSha256)))
            throw InvalidJournal();
        if (status.Phase is ManagedTransactionPhase.None or ManagedTransactionPhase.Staged)
        {
            if (status.OperationId.HasValue || status.RequestDigest is not null || status.StopRequested || status.VerifyPresetRoute)
                throw InvalidJournal();
        }
        else if (status.OperationId is null || status.OperationId == Guid.Empty || !IsDigest(status.RequestDigest) || status.WasRunning is null)
        {
            throw InvalidJournal();
        }
    }

    internal static bool IsDigest(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
    private static bool OptionalHash(string? value) => value is null || IsDigest(value);
    internal static bool IsTerminal(ManagedTransactionPhase phase) =>
        phase is ManagedTransactionPhase.Applied or ManagedTransactionPhase.Restored or ManagedTransactionPhase.RestoredUnverified;
    private static InvalidDataException InvalidJournal() => new("Invalid managed rollback metadata.");
    private string LivePath(RuleFileKind? kind) => kind.HasValue ? _paths.RuleFilePath(kind.Value) : _paths.ConfigFile;
    private string OriginalPath(RuleFileKind? kind) => Path.Combine(_directory, kind.HasValue ? $"{kind}.original" : "config.original");

    public void Save(ManagedTransactionDocument doc) =>
        Publish(_manifest, JsonSerializer.SerializeToUtf8Bytes(doc, ManagedTransactionJson.Default.ManagedTransactionDocument));
    public byte[]? ReadLive(RuleFileKind? kind)
    {
        var path = LivePath(kind);
        ManagedFileReplacement.RecoverFile(path);
        return Read(path, MaxFileBytes);
    }
    public void Snapshot(RuleFileKind? kind, byte[] bytes) => Publish(OriginalPath(kind), bytes);

    public string? LiveHash(RuleFileKind? kind)
    {
        var path = LivePath(kind);
        ManagedFileReplacement.RecoverFile(path);
        return FileHash(path);
    }

    public void VerifyDisplacement(ManagedFileEntry entry, string? liveHash, bool acknowledged)
    {
        if (entry.Publication is not { } publication || entry.Pending is null || liveHash != entry.Pending)
            return;
        var live = LivePath(entry.Kind);
        var archive = ManagedFilePublication.ArchivePath(_paths, live, publication);
        bool mustExist = entry.Current is not null && (acknowledged || entry.Current != entry.Pending);
        var result = ManagedFilePublication.CheckArchive(live, archive, entry.Current, entry.Pending, mustExist);
        if (!result.Success) throw new ManagedFileConflict(result.Message!);
    }

    public void CheckSnapshot(ManagedFileEntry entry)
    {
        if (entry.Original is not null && FileHash(OriginalPath(entry.Kind)) != entry.Original)
            throw new InvalidDataException("Original file snapshot missing or damaged.");
    }

    public byte[]? VerifiedOriginal(ManagedFileEntry entry)
    {
        if (entry.Original is null) return null;
        var original = Read(OriginalPath(entry.Kind), MaxFileBytes);
        if (original is null || ManagedFileTransaction.Hash(original) != entry.Original)
            throw new InvalidDataException("Original file snapshot missing or damaged.");
        return original;
    }

    private string RestoreArchivePath(ManagedFileEntry entry, Guid operationId) =>
        $"{OriginalPath(entry.Kind)}.{operationId:N}.displaced";

    public void VerifyRestoreDisplacement(ManagedFileEntry entry, Guid operationId, bool mustExist = false)
    {
        var archive = RestoreArchivePath(entry, operationId);
        string hash;
        using (var stream = OpenRead(archive, MaxFileBytes))
        {
            if (stream is null)
            {
                if (mustExist)
                    throw new ManagedFileConflict("The file displaced during rollback could not be verified.");
                return;
            }
            WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, archive);
            hash = Convert.ToHexString(SHA256.HashData(stream));
        }
        new FileInfo(archive).SetAccessControl(ManagedFilePermissions.PrivateFile());
        if (hash != entry.Original && hash != entry.Current && hash != entry.Pending)
            throw new ManagedFileConflict($"A managed file changed during rollback. Its contents were preserved in the private rollback directory ({Path.GetFileName(archive)}).");
    }

    public void Restore(ManagedFileEntry entry, Guid operationId, Func<string?> verifyLive)
    {
        string path = LivePath(entry.Kind);
        ManagedFileReplacement.RecoverFile(path);
        var original = VerifiedOriginal(entry);
        var live = ManagedFilePublication.ReadFile(path, trusted: true);
        if (original is null)
        {
            var expected = verifyLive();
            if (expected is null) return;
            if (live is null || expected != live.Hash ||
                !ManagedFilePublication.TryRemoveMatchingFile(path, expected, live.Security))
                throw new ManagedFileConflict("The managed file changed or is in use. Rollback could not remove it safely.");
            return;
        }

        ManagedFilePermissions.EnsurePrivateDirectory(_directory);
        var temp = $"{path}.{operationId:N}.restore.tmp";
        CheckPath(temp);
        File.Delete(temp); // Reclaim this operation's scratch file after an interruption.
        try
        {
            WriteNewFile(temp, original, live?.Security);
            CheckPath(temp);
            if (live is null)
                AclHelper.TryHardenAcl(temp);
            if (verifyLive() != live?.Hash)
                throw new ManagedFileConflict("The managed file changed before rollback publication. Its contents were preserved.");

            if (live is null)
            {
                // WRITE_THROUGH without REPLACE_EXISTING. A newly created destination wins.
                if (!MoveFileEx(temp, path, 0x8))
                    throw new IOException("Failed to restore the missing managed file without replacing another file.", Marshal.GetLastPInvokeError());
                return;
            }

            var archive = RestoreArchivePath(entry, operationId);
            CheckPath(archive);
            if (File.Exists(archive))
                throw new ManagedFileConflict("Rollback has an earlier displaced file to reconcile.");
            if (!ManagedFilePermissions.SameFileAccess(live.Security, ManagedFilePermissions.ReadTrustedFileAccess(path)))
                throw new ManagedFileConflict("The managed file access policy changed during rollback. Reload before retrying.");
            ManagedFileReplacement.Publish(temp, path, archive, live, entry.Original!, live.Security);
            VerifyRestoreDisplacement(entry, operationId, mustExist: true);
            if (!ManagedFilePermissions.SameFileAccess(live.Security, ManagedFilePermissions.ReadTrustedFileAccess(path)))
                throw new ManagedFileConflict("The managed file access policy changed after rollback publication.");
        }
        finally
        {
            if (!ManagedFileReplacement.HasReceipt(temp)) TryDelete(temp);
        }
    }

    public void CleanSnapshots(ManagedFileEntry[] entries, Guid? operationId = null)
    {
        foreach (var entry in entries)
        {
            TryDelete(OriginalPath(entry.Kind));
            if (operationId.HasValue)
                TryDelete(RestoreArchivePath(entry, operationId.Value));
        }
    }

    private static void TryDelete(string path)
    {
        try { CheckPath(path); File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException) { }
    }

    private static byte[]? Read(string path, int limit)
    {
        using var stream = OpenRead(path, limit);
        if (stream is null) return null;
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }

    private static string? FileHash(string path)
    {
        using var stream = OpenRead(path, MaxFileBytes);
        return stream is null ? null : Convert.ToHexString(SHA256.HashData(stream));
    }

    private static FileStream? OpenRead(string path, int limit)
    {
        CheckPath(path);
        FileStream stream;
        try { stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        if (stream.Length <= limit) return stream;
        stream.Dispose();
        throw new InvalidDataException("Managed file exceeds the rollback size limit.");
    }

    private void Publish(string destination, byte[] bytes)
    {
        CheckPath(_directory);
        ManagedFilePermissions.EnsurePrivateDirectory(_directory);
        // Always create a NEW temp, never write through a pre-existing hard link or reparse point.
        // The one fixed scratch file is safe to reclaim after a crash under the helper's store lock.
        string temp = Path.Combine(_directory, "publish.tmp");
        CheckPath(temp);
        CheckPath(destination);
        File.Delete(temp);
        try
        {
            WriteNewFile(temp, bytes);
            CheckPath(temp);
            CheckPath(destination);
            // WRITE_THROUGH publishes the flushed journal before control returns to the caller.
            if (!MoveFileEx(temp, destination, 0x1 | 0x8))
                throw new IOException("Failed to publish managed rollback data.", Marshal.GetLastPInvokeError());
        }
        finally
        {
            TryDelete(temp);
        }
    }

    private static void WriteNewFile(string path, byte[] bytes, FileSecurity? access = null)
    {
        using var stream = access is null
            ? new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)
            : ManagedFilePermissions.CreatePublicationFile(path, access);
        if (access is not null && !ManagedFilePermissions.SameFileAccess(access, ManagedFilePermissions.ReadTrustedFileAccess(stream, path)))
            throw new IOException("The managed rollback file could not preserve the live access policy.");
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
    }

    [LibraryImport("kernel32.dll", EntryPoint = "MoveFileExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool MoveFileEx(string existing, string replacement, uint flags);

    // Check ancestors before descendants; File.Exists alone suppresses access errors and cannot
    // distinguish a missing file from an unsafe link or an unreadable journal.
    internal static void CheckPath(string path)
    {
        var chain = new Stack<string>();
        for (string? part = path; part is not null; part = Path.GetDirectoryName(part))
            chain.Push(part);
        foreach (var part in chain)
        {
            try
            {
                if ((File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Managed rollback paths must not contain reparse points.");
            }
            catch (FileNotFoundException) { break; }
            catch (DirectoryNotFoundException) { break; }
        }
    }
}
