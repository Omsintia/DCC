using System;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using DnsCryptControl.Core.QueryLog;
using DnsCryptControl.Core.Security;
using Microsoft.Win32.SafeHandles;

namespace DnsCryptControl.UI.Services;

/// <summary>Reads each complete row once and clears consumed bytes without changing the append position.</summary>
public sealed class QueryLogReader : IQueryLogReader
{
    private const int MaxDrainBytes = 8 * 1024 * 1024;
    private const int MaxRotationBytes = 16 * 1024 * 1024;
    private const int RotationBatchLimit = 4;
    private const int MarkerLength = 17;
    private const FileShare LogShare = FileShare.ReadWrite | FileShare.Delete;
    private readonly string _path;
    private readonly object _gate = new();
    private readonly Dictionary<string, Rotation> _rotations = new(StringComparer.OrdinalIgnoreCase);
    private Cursor? _active;
    private Cursor? _retiring;

    private readonly record struct FileKey(uint Volume, ulong Index, DateTime CreationUtc)
    {
        public static FileKey From(WindowsFileIdentity identity) => new(identity.Volume, identity.Index, identity.CreationUtc);
    }

    private sealed class Cursor(FileKey key)
    {
        public FileKey Key { get; } = key;
        // Only opaque metadata is written into the cleared prefix. It survives gzip copying even
        // though the compressed file has a different Windows file ID.
        public byte[] Marker { get; } = [0, .. Guid.NewGuid().ToByteArray()];
        public bool MarkerConfirmed { get; set; }
        public long Offset { get; set; }
        public bool SkippingOversizedRow { get; set; }
        public bool Retired { get; set; }
    }

    private readonly record struct Rotation(FileKey Key, bool Compressed);

    public QueryLogReader(string? queryLogPath = null)
    {
        _path = queryLogPath ?? UiPaths.QueryLogFile;
    }

    public DrainedQueries Drain()
    {
        lock (_gate)
        {
            return DrainOwnedLog();
        }
    }

    private DrainedQueries DrainOwnedLog()
    {
        var lines = new List<QueryLogLine>();
        var hadReadError = false;
        try
        {
            var path = GetLocalPath();
            using var stream = OpenActive(path, out var key);
            if (stream is not null && _active?.Key != key)
            {
                hadReadError = _retiring is { Retired: false };
                _retiring = _active is { Retired: false } ? _active : null;
                _active = new Cursor(key);
            }

            hadReadError |= ReadRotations(path, lines);
            if (_retiring is { Retired: false })
                hadReadError = true;
            else
                _retiring = null;

            if (stream is not null && _active is { Retired: false } cursor)
                hadReadError |= ReadActive(path, stream, cursor, lines);
        }
        catch (Exception ex) when (IsLogAccessError(ex))
        {
            hadReadError = true;
        }

        return lines.Count == 0 && !hadReadError
            ? DrainedQueries.Empty
            : new DrainedQueries(lines, hadReadError);
    }

    private static FileStream? OpenActive(string path, out FileKey key)
    {
        try
        {
            return OpenVerified(path, FileAccess.ReadWrite, out key);
        }
        catch (IOException)
        {
            try
            {
                return OpenVerified(path, FileAccess.ReadWrite, out key);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                key = default;
                return null;
            }
        }
    }

    private static FileStream OpenVerified(string path, FileAccess access, out FileKey key)
    {
        var stream = new FileStream(path, FileMode.Open, access, LogShare, bufferSize: 1);
        try
        {
            key = FileKey.From(WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path));
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static bool ReadActive(string path, FileStream stream, Cursor cursor, List<QueryLogLine> lines)
    {
        var length = stream.Length;
        var truncated = length < cursor.Offset;
        if (truncated)
        {
            cursor.Offset = 0;
            cursor.SkippingOversizedRow = false;
            cursor.MarkerConfirmed = false;
        }

        var count = (int)Math.Min(length - cursor.Offset, MaxDrainBytes);
        if (count == 0) return truncated;

        var buffer = new byte[count];
        stream.Position = cursor.Offset;
        var read = stream.ReadAtLeast(buffer, count, throwOnEndOfStream: false);
        if (read != count) return true;

        var first = 0;
        if (cursor.SkippingOversizedRow)
        {
            first = Array.IndexOf(buffer, (byte)'\n') + 1;
            if (first == 0)
                first = read;
            else
                cursor.SkippingOversizedRow = false;
        }
        var end = LastNewlineExclusiveEnd(buffer, read);
        var oversizedRow = end == 0 && read == MaxDrainBytes;
        if (oversizedRow) cursor.SkippingOversizedRow = true;
        var consumed = Math.Max(end, first);
        if (oversizedRow) consumed = read;
        if (consumed == 0) return truncated;

        // Recheck before changing an open file that the proxy may have renamed. If it moved, the
        // rotation pass can read the untouched suffix by its actual identity or its cleared prefix.
        try
        {
            WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
        }
        catch (IOException)
        {
            return truncated;
        }

        AppendLines(lines, buffer, first, end);
        var from = cursor.Offset;
        cursor.Offset += consumed;
        ClearConsumedBytes(stream.SafeFileHandle, cursor, buffer.AsSpan(0, consumed), from);
        if (from < MarkerLength && cursor.Offset >= MarkerLength)
        {
            // Prove the tag was written before Lumberjack can copy a renamed file. If this
            // check fails, an untagged gzip might contain rows already counted from this handle.
            try
            {
                WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
                cursor.MarkerConfirmed = true;
            }
            catch (IOException)
            {
                // The next rotation pass will verify the predecessor before accepting its rows.
            }
        }
        return truncated || oversizedRow;
    }

    private static void ClearConsumedBytes(SafeFileHandle handle, Cursor cursor, Span<byte> bytes, long from)
    {
        // A positional overwrite only touches bytes already parsed. An append can land before,
        // during or after it without being copied, moved or truncated. Never hold an exclusive lock.
        bytes.Clear();
        if (from == 0 && bytes.Length >= MarkerLength)
            cursor.Marker.CopyTo(bytes);
        RandomAccess.Write(handle, bytes, from);
        if (from > 0 && from < MarkerLength && cursor.Offset >= MarkerLength)
            RandomAccess.Write(handle, cursor.Marker, 0);
    }

    private bool ReadRotations(string path, List<QueryLogLine> lines)
    {
        var names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var candidate in EnumerateRotations(path))
                names.Add(candidate.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? candidate[..^3] : candidate);
        }
        catch (DirectoryNotFoundException)
        {
            return _active is not null;
        }

        foreach (var known in _rotations.Keys.ToArray())
        {
            if (!names.Contains(known)) _rotations.Remove(known);
        }

        var hadReadError = false;
        var newRotations = 0;
        foreach (var name in names)
        {
            try
            {
                using var stream = OpenRotation(name, out var rotation);
                if (_rotations.TryGetValue(name, out var old))
                {
                    if (old == rotation || (!old.Compressed && rotation.Compressed))
                    {
                        // Lumberjack creates gzip before unlinking its plaintext input. Both names
                        // refer to one logical rotation, even though the gzip has its own file ID.
                        _rotations[name] = rotation;
                        continue;
                    }
                    hadReadError = true; // A rotation name was reused during this capture.
                }

                if (++newRotations > RotationBatchLimit) break;
                try
                {
                    var body = ReadRotationBytes(stream, rotation.Compressed);
                    hadReadError |= ReadRotation(body, rotation, lines);
                }
                catch (InvalidDataException)
                {
                    hadReadError = true;
                }
                _rotations[name] = rotation;
            }
            catch (Exception ex) when (IsLogAccessError(ex))
            {
                // Compression, age/backup limits and sharing can move files between enumeration
                // and open. Retain their eligibility for retry and keep the other logs usable.
                hadReadError = true;
            }
        }

        return hadReadError;
    }

    private static FileStream OpenRotation(string name, out Rotation rotation)
    {
        try
        {
            var plain = OpenVerified(name, FileAccess.Read, out var key);
            rotation = new(key, Compressed: false);
            return plain;
        }
        catch (FileNotFoundException)
        {
            var compressed = OpenVerified(name + ".gz", FileAccess.Read, out var key);
            rotation = new(key, Compressed: true);
            return compressed;
        }
    }

    private static byte[] ReadRotationBytes(FileStream stream, bool compressed)
    {
        var length = stream.Length;
        if (compressed)
        {
            if (length < 18 || length > MaxRotationBytes + 64 * 1024)
                throw new InvalidDataException("Invalid compressed query log size.");
            // Lumberjack writes one gzip member. Its trailer gives the expanded size, so never
            // grow an unbounded buffer for corrupt compressed input.
            Span<byte> trailer = stackalloc byte[sizeof(uint)];
            stream.Position = length - trailer.Length;
            stream.ReadExactly(trailer);
            length = BinaryPrimitives.ReadUInt32LittleEndian(trailer);
            stream.Position = 0;
        }
        if (length > MaxRotationBytes)
            throw new InvalidDataException("Rotated query log exceeds the supported read size.");

        var bytes = new byte[(int)length];
        if (compressed)
        {
            using var decoder = new GZipStream(stream, CompressionMode.Decompress, leaveOpen: true);
            decoder.ReadExactly(bytes);
            if (decoder.ReadByte() != -1)
                throw new InvalidDataException("Compressed query log size does not match its contents.");
        }
        else
        {
            stream.ReadExactly(bytes);
        }
        return bytes;
    }

    private bool ReadRotation(byte[] body, Rotation rotation, List<QueryLogLine> lines)
    {
        var cursor = FindSourceCursor(body, rotation);
        var offset = cursor?.Offset ?? 0;
        if (offset > body.Length)
            return true;
        var first = (int)offset;
        if (cursor is not null)
        {
            cursor.Retired = true;
            if (cursor.SkippingOversizedRow)
            {
                first = Array.IndexOf(body, (byte)'\n', first) + 1;
                if (first == 0) return true;
            }
        }
        else if ((body.Length != 0 && body[0] == 0) ||
            (rotation.Compressed && (_retiring is { Offset: > 0, Retired: false } ||
                _active is { Offset: > 0, MarkerConfirmed: false, Retired: false })))
        {
            // An unrecognized cleared prefix may contain rows already reported. Leave these
            // counts explicitly incomplete rather than treating the file as a new generation.
            return true;
        }

        var end = LastNewlineExclusiveEnd(body, body.Length);
        AppendLines(lines, body, first, end);
        return end != body.Length;
    }

    private Cursor? FindSourceCursor(byte[] body, Rotation rotation)
    {
        if (BelongsTo(_retiring, body, rotation)) return _retiring;
        if (BelongsTo(_active, body, rotation)) return _active;
        return null;
    }

    private static bool BelongsTo(Cursor? cursor, byte[] body, Rotation rotation) =>
        cursor is not null && (rotation.Compressed
            ? body.AsSpan().StartsWith(cursor.Marker)
            : cursor.Key == rotation.Key);

    private static void AppendLines(List<QueryLogLine> lines, byte[] body, int first, int end)
    {
        if (end > first)
            lines.AddRange(QueryLogParser.ParseLines(DecodeUtf8(body, first, end - first)));
    }

    private string GetLocalPath()
    {
        var path = Path.GetFullPath(_path);
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            throw new IOException("A fixed local capture path is required.");
        return path;
    }

    private static bool IsLogAccessError(Exception error) =>
        error is IOException or UnauthorizedAccessException or InvalidDataException;
    /// <summary>Returns the exclusive end index of the complete-line prefix: one past the LAST
    /// <c>'\n'</c> in <c>buffer[0, count)</c>, or 0 when there is no newline at all (the whole buffer is
    /// a single partial line). The slice <c>[0, result)</c> is exactly the bytes that end in a newline —
    /// every complete line, leaving an unfinished row for the next append.</summary>
    private static int LastNewlineExclusiveEnd(byte[] buffer, int count)
    {
        for (var i = count - 1; i >= 0; i--)
        {
            if (buffer[i] == (byte)'\n')
            {
                return i + 1;
            }
        }

        return 0;
    }

    private static string DecodeUtf8(byte[] buffer, int start, int count)
    {
        if (start == 0 && count >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
        {
            start = 3;
            count -= 3;
        }

        return Encoding.UTF8.GetString(buffer, start, count);
    }

    public bool Purge(bool includeRotations = true)
    {
        lock (_gate)
        {
            _active = _retiring = null;
            _rotations.Clear();
            return PurgeOwnedFiles(includeRotations);
        }
    }

    private bool PurgeOwnedFiles(bool includeRotations)
    {
        try
        {
            var path = GetLocalPath();
            VerifyDirectory(path);
            var complete = PurgeFile(path);
            if (!includeRotations) return complete;
            foreach (var file in EnumerateRotations(path))
                complete &= PurgeFile(file);
            return complete;
        }
        catch (DirectoryNotFoundException) { return true; }
        catch (FileNotFoundException) { return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static void VerifyDirectory(string path)
    {
        for (var parent = new DirectoryInfo(Path.GetDirectoryName(path)!); parent is not null; parent = parent.Parent)
        {
            if ((File.GetAttributes(parent.FullName) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The capture directory cannot be redirected.");
        }
    }

    private static IEnumerable<string> EnumerateRotations(string path)
    {
        // dnscrypt-proxy's Lumberjack logger names both forms from the original log timestamp.
        var prefix = Path.GetFileNameWithoutExtension(path) + "-";
        var extension = Path.GetExtension(path);
        VerifyDirectory(path);
        var directory = new DirectoryInfo(Path.GetDirectoryName(path)!);
        foreach (var file in directory.EnumerateFiles(prefix + "*" + extension + "*"))
        {
            var name = file.Name.AsSpan();
            if (name.EndsWith(".gz", StringComparison.OrdinalIgnoreCase)) name = name[..^3];
            if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !name.EndsWith(extension, StringComparison.OrdinalIgnoreCase)) continue;
            var timestamp = name.Slice(prefix.Length, name.Length - prefix.Length - extension.Length);
            if (DateTime.TryParseExact(timestamp, "yyyy-MM-dd'T'HH-mm-ss.fff", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out _))
                yield return file.FullName;
        }
    }

    private static bool PurgeFile(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                return false;
            // A still-open writer can share writes but deny deletion. Clear the history through the
            // verified file handle before marking it for deletion. A subsequent cleanup attempt can
            // remove a surviving empty file. If only delete access is granted, still try to unlink it.
            try
            {
                using var file = File.Open(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                WindowsFileIdentity.VerifyLocalFile(file.SafeFileHandle, path);
                if (file.Length != 0) file.SetLength(0);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Unlinking below independently verifies the path and single-link identity.
            }
            return TryDeleteVerified(path);
        }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static bool TryDeleteVerified(string path)
    {
        const uint deleteAndReadAttributes = 0x10000 | 0x80;
        const uint openExisting = 3;
        using (var handle = CreateFileW(path, deleteAndReadAttributes, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, openExisting, 0, IntPtr.Zero))
        {
            if (handle.IsInvalid) return Marshal.GetLastWin32Error() is 2 or 3;
            WindowsFileIdentity.VerifyLocalFile(handle, path);
            // FileDispositionInfo applies to this exact open file; a path replacement between
            // the identity check and removal must never redirect deletion to another file.
            const int fileDispositionInfo = 4;
            byte delete = 1;
            if (!SetFileInformationByHandle(handle, fileDispositionInfo, ref delete, 1)) return false;
        }
        // Another open handle can delay removal even after Windows accepts the request.
        try { _ = File.GetAttributes(path); return false; }
        catch (FileNotFoundException) { return true; }
        catch (DirectoryNotFoundException) { return true; }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr securityAttributes, uint creationDisposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int informationClass,
        ref byte delete, uint size);
}
