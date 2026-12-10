using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using Microsoft.Win32.SafeHandles;

namespace DnsCryptControl.Service.Windows;

// Keep the incumbent's original name available until custody is durable. Both subsequent renames
// are within its directory and refuse to overwrite another file. The draft's presence distinguishes
// an interrupted rename from an administrator removing the published file after the draft moved.
internal static partial class ManagedFileReplacement
{
    private const string ReceiptSuffix = ".publish";
    private const string HeldSuffix = ".displaced";
    private static readonly object Gate = new();

    internal static void Publish(string draft, string live, string? backup, ManagedPublicationFile? original,
        string candidateHash, FileSecurity candidateAccess)
    {
        lock (Gate)
        {
            if (backup is null)
            {
                RenameVerified(draft, live, candidateHash, ManagedFilePermissions.AccessFingerprint(candidateAccess));
                return;
            }

            // ReplaceFile also preserves named streams and specialized NTFS storage. Keep that
            // behavior for such files, with the caller's existing exact post-publication check.
            bool plainStorage;
            using (var metadata = new FileStream(live, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                plainStorage = HasPlainStorage(metadata, live);
            if (!plainStorage)
            {
                File.Replace(draft, live, backup);
                return;
            }

            var receipt = draft + ReceiptSuffix;
            var held = draft + HeldSuffix;
            if (!TryGetLivePath(receipt, out var ownedLive) || !SamePath(live, ownedLive))
                throw new IOException("Unexpected managed publication draft.");
            var directory = Path.GetDirectoryName(live)!;
            var relativeBackup = Path.GetRelativePath(directory, backup);
            _ = ResolveArchive(live, draft, relativeBackup);
            ManagedTransactionStorage.CheckPath(held);
            if (original is null || !ManagedFilePermissions.SameFileAccess(original.Security, candidateAccess))
                throw Conflict("The staged managed file access policy could not be verified.");

            var accessHash = ManagedFilePermissions.AccessFingerprint(original.Security);
            var pendingBackup = $"{backup}.{Guid.NewGuid():N}.new";
            var ownsPending = false;
            var prepared = false;
            try
            {
                using var candidate = OpenLocked(draft);
                if (!MatchesFile(candidate, draft, candidateHash, accessHash))
                    throw Conflict("The managed publication draft changed before replacement.");

                Intent intent;
                using (var incumbent = OpenLocked(live))
                {
                    if ((File.GetAttributes(live) & FileAttributes.ReadOnly) != 0)
                        throw new UnauthorizedAccessException("The managed file is read-only.");
                    if (!HasPlainStorage(incumbent, live) || !MatchesFile(incumbent, live, original.Hash, accessHash))
                        throw Conflict("The managed file changed before replacement. Reload before saving.");

                    // Capture the locked object that will be renamed. The handle keeps later
                    // writers from changing its bytes or name during the copy.
                    using (var output = CreatePrivate(pendingBackup))
                    {
                        ownsPending = true;
                        incumbent.Position = 0;
                        incumbent.CopyTo(output);
                        output.Flush(flushToDisk: true);
                    }
                    string archiveIdentity;
                    using (var archive = new FileStream(pendingBackup, FileMode.Open, FileAccess.Read, FileShare.Read))
                        archiveIdentity = ArchiveIdentity(archive, pendingBackup);
                    intent = new(original.Hash, candidateHash, accessHash, relativeBackup, archiveIdentity);
                    WriteIntent(receipt, intent);
                    prepared = true;
                    MoveNew(pendingBackup, backup);
                    ownsPending = false;
                    using var verified = OpenVerifiedArchive(backup, intent);
                    if (!HasPlainStorage(incumbent, live) ||
                        ManagedFilePermissions.AccessFingerprint(ManagedFilePermissions.ReadTrustedFileAccess(incumbent, live)) != accessHash)
                        throw Conflict("The managed file access policy changed before replacement.");
                    RenameByHandle(incumbent.SafeFileHandle, held);
                }

                using var verifiedArchive = OpenVerifiedArchive(backup, intent);
                VerifyHeld(held, intent);
                RenameByHandle(candidate.SafeFileHandle, live);
            }
            catch (Exception ex) when (prepared && ex is (IOException or UnauthorizedAccessException))
            {
                RecoverReceipt(live, receipt);
                throw;
            }
            finally
            {
                if (ownsPending)
                {
                    try { File.Delete(pendingBackup); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
            RecoverReceipt(live, receipt);
        }
    }

    internal static void RecoverFile(string live) => Recover(Path.GetDirectoryName(live)!, live);

    internal static void RecoverDirectory(string directory) => Recover(directory, null);

    private static void Recover(string directory, string? live)
    {
        lock (Gate)
        {
            ManagedTransactionStorage.CheckPath(directory);
            if (!Directory.Exists(directory)) return;
            var pattern = live is null ? "*.tmp.publish" : Path.GetFileName(live) + ".*.tmp.publish";
            foreach (var receipt in Directory.EnumerateFiles(directory, pattern))
            {
                if (TryGetLivePath(receipt, out var target) && (live is null || SamePath(live, target)))
                    RecoverReceipt(target, receipt);
            }
        }
    }

    private static void RecoverReceipt(string live, string receipt)
    {
        var directory = Path.GetDirectoryName(live)!;
        ManagedFilePermissions.VerifyTrustedDirectory(directory);
        var intent = ReadIntent(receipt);
        var draft = receipt[..^ReceiptSuffix.Length];
        var backup = ResolveArchive(live, draft, intent.Backup);
        var held = draft + HeldSuffix;
        var incumbent = ManagedFilePublication.ReadFile(held, trusted: true);
        var staged = ManagedFilePublication.ReadFile(draft, trusted: true);
        var current = ManagedFilePublication.ReadFile(live, trusted: true);
        var restored = false;
        if (staged is not null && (!ManagedFilePublication.SameHash(staged.Hash, intent.StagedHash) ||
            ManagedFilePermissions.AccessFingerprint(staged.Security) != intent.AccessHash))
            throw Conflict("The interrupted managed replacement could not verify its draft.");

        if (incumbent is not null)
        {
            using var archive = OpenVerifiedArchive(backup, intent);
            VerifyHeld(held, intent);
            if (current is null && staged is not null)
            {
                RenameVerified(held, live, intent.OriginalHash, intent.AccessHash);
                var recovered = ManagedFilePublication.ReadFile(live, trusted: true);
                if (recovered is null || !Matches(intent, recovered.Hash, recovered.Security))
                    throw Conflict("The recovered managed file could not be verified.");
                restored = true;
            }
            else if (!ManagedFilePublication.TryRemoveMatchingFile(held, intent.OriginalHash, incumbent.Security))
            {
                throw Conflict("The displaced managed file changed before cleanup. Its contents were preserved.");
            }
        }
        else if (staged is not null && (current is null || !Matches(intent, current.Hash, current.Security)))
        {
            throw Conflict("The interrupted managed replacement could not verify the incumbent file.");
        }

        // A rollback retries with the same archive name. If this attempt never published the
        // draft and the incumbent is still live, return that verified archive slot for retry.
        if (backup.EndsWith(".displaced", StringComparison.OrdinalIgnoreCase) && staged is not null &&
            (restored || incumbent is null) && File.Exists(backup))
        {
            WindowsFileIdentity identity;
            using (var archive = OpenVerifiedArchive(backup, intent))
                identity = WindowsFileIdentity.VerifyLocalFile(archive.SafeFileHandle, backup);
            if (!ManagedFilePublication.TryRemoveMatchingFile(backup, intent.OriginalHash, expectedIdentity: identity))
                throw Conflict("The interrupted rollback archive could not be retired safely.");
        }
        if (staged is not null && !ManagedFilePublication.TryRemoveMatchingFile(draft, intent.StagedHash, staged.Security))
            throw Conflict("The verified draft could not be retired safely.");
        File.Delete(receipt);
    }

    private static void VerifyHeld(string held, Intent intent)
    {
        using var stream = new FileStream(held, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!HasPlainStorage(stream, held) || !MatchesFile(stream, held, intent.OriginalHash, intent.AccessHash))
            throw Conflict("The displaced managed file could not be verified.");
    }

    private static bool HasPlainStorage(FileStream stream, string path)
    {
        WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
        const FileAttributes specialStorage = FileAttributes.Encrypted | FileAttributes.Compressed | FileAttributes.SparseFile;
        if ((File.GetAttributes(path) & specialStorage) != 0) return false;

        // FILE_STREAM_INFO has its UTF-16 name at byte 24. A single unnamed data stream fits.
        const string defaultStream = "::$DATA";
        const uint bufferSize = 64;
        var buffer = Marshal.AllocHGlobal((int)bufferSize);
        try
        {
            return GetFileInformationByHandleEx(stream.SafeFileHandle, 7, buffer, bufferSize) && // FileStreamInfo
                Marshal.ReadInt32(buffer) == 0 &&
                Marshal.ReadInt32(buffer, 4) == defaultStream.Length * sizeof(char) &&
                string.Equals(Marshal.PtrToStringUni(buffer + 24, defaultStream.Length), defaultStream, StringComparison.Ordinal);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static bool Matches(Intent intent, string hash, FileSecurity access) =>
        ManagedFilePublication.SameHash(hash, intent.OriginalHash) &&
        ManagedFilePermissions.AccessFingerprint(access) == intent.AccessHash;

    private static bool MatchesFile(FileStream stream, string path, string hash, string accessHash) =>
        stream.Length <= ManagedTransactionStorage.MaxFileBytes &&
        ManagedFilePermissions.AccessFingerprint(ManagedFilePermissions.ReadTrustedFileAccess(stream, path)) == accessHash &&
        ManagedFilePublication.SameHash(Convert.ToHexString(SHA256.HashData(stream)), hash);

    private static FileStream OpenVerifiedArchive(string path, Intent intent)
    {
        ManagedTransactionStorage.CheckPath(path);
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            _ = ManagedFilePermissions.ReadTrustedFileAccess(stream, path);
            if (ArchiveIdentity(stream, path) != intent.ArchiveIdentity ||
                stream.Length > ManagedTransactionStorage.MaxFileBytes ||
                !ManagedFilePublication.SameHash(Convert.ToHexString(SHA256.HashData(stream)), intent.OriginalHash))
                throw Conflict("The private displaced-file backup could not be verified.");
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static string ArchiveIdentity(FileStream archive, string path)
    {
        var identity = WindowsFileIdentity.VerifyLocalFile(archive.SafeFileHandle, path);
        return $"{identity.Volume:X8}:{identity.Index:X16}";
    }

    private static FileStream OpenLocked(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        var handle = ManagedFilePublication.OpenForDelete(ManagedFilePublication.ExtendedLocalPath(path), 0x80000000 | 0x00010000,
            1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (!handle.IsInvalid)
        {
            try { return new FileStream(handle, FileAccess.Read); }
            catch { handle.Dispose(); throw; }
        }
        int error = Marshal.GetLastPInvokeError();
        handle.Dispose();
        throw new IOException($"The managed file could not be locked for replacement (Windows error {error}).", error);
    }

    private static void RenameVerified(string from, string to, string hash, string accessHash)
    {
        using var stream = OpenLocked(from);
        if (!MatchesFile(stream, from, hash, accessHash))
            throw Conflict("The managed file changed before its verified rename.");
        RenameByHandle(stream.SafeFileHandle, to);
    }

    internal static bool HasReceipt(string draft)
    {
        try { _ = File.GetAttributes(draft + ReceiptSuffix); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static FileStream CreatePrivate(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write,
            FileShare.None, 4096, FileOptions.WriteThrough, ManagedFilePermissions.PrivateFile());
    }

    private static void WriteIntent(string receipt, Intent intent)
        => PublishPrivateFile(receipt, output =>
            output.Write(Encoding.UTF8.GetBytes($"{intent.OriginalHash}\n{intent.StagedHash}\n{intent.AccessHash}\n{intent.Backup}\n{intent.ArchiveIdentity}\n")));

    private static void PublishPrivateFile(string path, Action<FileStream> write)
    {
        var pending = $"{path}.{Guid.NewGuid():N}.new";
        var owned = false;
        try
        {
            using (var output = CreatePrivate(pending))
            {
                owned = true;
                write(output);
                output.Flush(flushToDisk: true);
            }
            MoveNew(pending, path);
            owned = false;
        }
        finally
        {
            if (owned)
            {
                try { File.Delete(pending); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static Intent ReadIntent(string receipt)
    {
        ManagedTransactionStorage.CheckPath(receipt);
        using var stream = new FileStream(receipt, FileMode.Open, FileAccess.Read, FileShare.Read);
        _ = ManagedFilePermissions.ReadTrustedFileAccess(stream, receipt);
        if (stream.Length > 4096) throw new IOException("Invalid managed replacement receipt.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var original = reader.ReadLine();
        var candidate = reader.ReadLine();
        var access = reader.ReadLine();
        var backup = reader.ReadLine();
        var archiveIdentity = reader.ReadLine();
        if (!ManagedTransactionStorage.IsDigest(original) || !ManagedTransactionStorage.IsDigest(candidate) ||
            !ManagedTransactionStorage.IsDigest(access) || backup is null ||
            archiveIdentity is not { Length: 25 } || archiveIdentity[8] != ':' ||
            !archiveIdentity[..8].All(char.IsAsciiHexDigit) || !archiveIdentity[9..].All(char.IsAsciiHexDigit) ||
            reader.ReadLine() is not null)
            throw new IOException("Invalid managed replacement receipt.");
        return new(original!, candidate!, access!, backup, archiveIdentity);
    }

    private static string ResolveArchive(string live, string draft, string relative)
    {
        var directory = Path.GetDirectoryName(live)!;
        var parts = relative.Split('\\', '/');
        var leaf = parts[^1];
        if (leaf.Length == 0 || leaf.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
            leaf[^1] is ' ' or '.' ||
            !((parts is ["backups", _] && leaf.EndsWith(".bak", StringComparison.Ordinal)) ||
              (parts is ["state", "managed-apply", _] && leaf.EndsWith(".displaced", StringComparison.Ordinal))))
            throw new IOException("Invalid managed replacement archive path.");
        var liveName = Path.GetFileName(live);
        var id = Path.GetFileName(draft).Substring(liveName.Length + 1, 32);
        if (draft.EndsWith(".restore.tmp", StringComparison.OrdinalIgnoreCase))
        {
            var paths = new ProtectedPaths(directory);
            string? snapshot = SamePath(live, paths.ConfigFile) ? "config.original" : null;
            foreach (var kind in Enum.GetValues<RuleFileKind>())
                if (SamePath(live, paths.RuleFilePath(kind))) snapshot = $"{kind}.original";
            if (snapshot is null || parts.Length != 3 ||
                !string.Equals(leaf, $"{snapshot}.{id}.displaced", StringComparison.OrdinalIgnoreCase))
                throw new IOException("Invalid managed rollback archive identity.");
        }
        else
        {
            var prefix = liveName + ".";
            var suffix = "." + id + ".bak";
            if (parts.Length != 2 || !leaf.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !leaf.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ||
                leaf.Length - prefix.Length - suffix.Length != 17 ||
                !leaf.Substring(prefix.Length, 17).All(char.IsAsciiDigit))
                throw new IOException("Invalid managed publication archive identity.");
        }
        var path = Path.Combine(directory, relative);
        ManagedTransactionStorage.CheckPath(path);
        return path;
    }

    private static bool TryGetLivePath(string receipt, out string live)
    {
        live = "";
        var name = Path.GetFileName(receipt);
        var suffix = name.EndsWith(".restore.tmp.publish", StringComparison.OrdinalIgnoreCase)
            ? ".restore.tmp.publish" : ".tmp.publish";
        if (!name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return false;
        var stem = name.AsSpan(0, name.Length - suffix.Length);
        var separator = stem.LastIndexOf('.');
        if (separator <= 0 || !Guid.TryParseExact(stem[(separator + 1)..], "N", out _)) return false;
        live = Path.Combine(Path.GetDirectoryName(receipt)!, stem[..separator].ToString());
        return true;
    }

    private static bool SamePath(string first, string second) =>
        string.Equals(Path.GetFullPath(first), Path.GetFullPath(second), StringComparison.OrdinalIgnoreCase);

    private static void MoveNew(string from, string to)
    {
        if (!ManagedTransactionStorage.MoveFileEx(ManagedFilePublication.ExtendedLocalPath(from),
                ManagedFilePublication.ExtendedLocalPath(to), 0x8)) // WRITE_THROUGH, no overwrite or cross-volume copy
        {
            int error = Marshal.GetLastPInvokeError();
            throw new IOException($"A managed file could not be moved without replacing another file (Windows error {error}).", error);
        }
    }

    private static void RenameByHandle(SafeFileHandle file, string destination)
    {
        var path = Encoding.Unicode.GetBytes(ManagedFilePublication.ExtendedLocalPath(destination));
        int lengthOffset = Marshal.OffsetOf<RenameInformation>(nameof(RenameInformation.Length)).ToInt32();
        int nameOffset = Marshal.OffsetOf<RenameInformation>(nameof(RenameInformation.Name)).ToInt32();
        var buffer = new byte[nameOffset + path.Length + sizeof(char)];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(lengthOffset), (uint)path.Length);
        path.CopyTo(buffer, nameOffset);
        var pointer = Marshal.AllocHGlobal(buffer.Length);
        try
        {
            Marshal.Copy(buffer, 0, pointer, buffer.Length);
            if (!SetFileInformationByHandle(file, 3, pointer, (uint)buffer.Length)) // FileRenameInfo
            {
                int error = Marshal.GetLastPInvokeError();
                throw new IOException($"The incumbent managed file could not be displaced safely (Windows error {error}).", error);
            }
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }

    private static ManagedFileConflict Conflict(string message) => new(message);

    private sealed record Intent(string OriginalHash, string StagedHash, string AccessHash, string Backup, string ArchiveIdentity);

    [StructLayout(LayoutKind.Sequential)]
    private struct RenameInformation
    {
        public uint ReplaceIfExists;
        public IntPtr RootDirectory;
        public uint Length;
        public ushort Name;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, IntPtr information, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle file, int informationClass, IntPtr information, uint size);
}
