using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using Microsoft.Win32.SafeHandles;

namespace DnsCryptControl.Service.Windows;

internal sealed record ManagedPublicationId(Guid Id, DateTimeOffset Utc)
{
    public static ManagedPublicationId New() => new(Guid.NewGuid(), DateTimeOffset.UtcNow);
}
internal sealed record ManagedPublicationBasis(ManagedPublicationId Publication, string? PreviousHash);
internal sealed record ManagedPublicationFile(string Hash, FileSecurity Security);

internal static partial class ManagedFilePublication
{
    internal static string ArchivePath(ProtectedPaths paths, string live, ManagedPublicationId publication) =>
        Path.Combine(paths.BackupsDir, $"{Path.GetFileName(live)}.{publication.Utc.UtcDateTime:yyyyMMddHHmmssfff}.{publication.Id:N}.bak");

    internal static string? Fingerprint(string path)
    {
        ManagedTransactionStorage.CheckPath(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    internal static bool SameHash(string? actual, string? expected) => string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);

    internal static ManagedPublicationFile? ReadFile(string path, bool trusted)
    {
        ManagedTransactionStorage.CheckPath(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            var security = trusted ? ManagedFilePermissions.ReadTrustedFileAccess(stream, path) :
                ManagedFilePermissions.ReadFileAccess(stream, path);
            return new(Convert.ToHexString(SHA256.HashData(stream)), security);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    // The archive identifies the actual displaced file. A successful OS call alone cannot
    // acknowledge a content-CAS write.
    internal static PlatformResult CheckArchive(string live, string archive, string? expected, string candidate, bool mustExist)
    {
        var displaced = ReadFile(archive, trusted: false);
        if (displaced is null)
            return mustExist ? Conflict("The displaced file could not be verified.") : PlatformResult.Ok();
        var actual = displaced.Hash;
        var permissions = displaced.Security;
        // Moving the displaced file under the private backup parent can change its inherited
        // ACEs. The archive proves the displaced bytes. Check live file access at the live path.
        bool matched = SameHash(actual, expected);
        if (!matched) permissions = RememberDisplacedAccess(archive, permissions);
        new FileInfo(archive).SetAccessControl(ManagedFilePermissions.PrivateFile());
        if (matched) return PlatformResult.Ok();

        // Always keep the displaced administrator bytes in the private archive, including when
        // the live file changed again, is locked, or the correction is interrupted.
        string evidence = Path.GetFileName(archive);
        if (SameHash(Fingerprint(live), candidate))
        {
            try
            {
                if (ReturnDisplaced(live, archive, actual, candidate, permissions))
                    return Conflict($"The managed file changed during publication. That edit was restored. A private copy is in backups/{evidence}.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Conflicting content is preserved even if a correction cannot safely complete.
            }
        }
        return Conflict($"The managed file changed during publication. Review the current file and the displaced version in backups/{evidence}.");
    }

    // Protect the archived data without losing the permissions needed to return it to the live
    // path after a helper interruption. Ordinary, matching backups need no descriptor sidecar.
    private static FileSecurity RememberDisplacedAccess(string archive, FileSecurity current)
    {
        var path = archive + ".access";
        ManagedTransactionStorage.CheckPath(path);
        if (File.Exists(path))
        {
            using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (source.Length > 256 * 1024) throw new IOException("Invalid archived access descriptor.");
            byte[] data = new byte[(int)source.Length];
            source.ReadExactly(data);
            var restored = new FileSecurity();
            restored.SetSecurityDescriptorBinaryForm(data, ManagedFilePermissions.PublicationSections);
            // Earlier sidecars retained only the DACL. The physical archive kept the identity.
            var sidType = typeof(System.Security.Principal.SecurityIdentifier);
            if (restored.GetOwner(sidType) is null)
                restored.SetOwner(current.GetOwner(sidType) ?? throw new IOException("Missing archived file owner."));
            if (restored.GetGroup(sidType) is null)
                restored.SetGroup(current.GetGroup(sidType) ?? throw new IOException("Missing archived file group."));
            return restored;
        }
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileInfo(temp).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096,
                       FileOptions.WriteThrough, ManagedFilePermissions.PrivateFile()))
            {
                output.Write(current.GetSecurityDescriptorBinaryForm());
                output.Flush(true);
            }
            File.Move(temp, path, overwrite: false);
        }
        finally
        {
            try { File.Delete(temp); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return current;
    }

    private static bool ReturnDisplaced(string live, string archive, string archiveHash, string candidate, FileSecurity access)
    {
        string temp = live + "." + Guid.NewGuid().ToString("N") + ".conflict.tmp";
        bool ownsTemp = false;
        try
        {
            using (var target = ManagedFilePermissions.CreatePublicationFile(temp, access))
            {
                ownsTemp = true;
                if (!ManagedFilePermissions.SameFileAccess(access, ManagedFilePermissions.ReadTrustedFileAccess(target, temp)))
                    return false;
                using var source = new FileStream(archive, FileMode.Open, FileAccess.Read, FileShare.Read);
                source.CopyTo(target);
                target.Flush(true);
            }
            if (!SameHash(Fingerprint(temp), archiveHash)) return false;
            if (!TryRemoveMatchingFile(live, candidate)) return false;
            // A writer that creates the path after removal wins the no-overwrite move.
            File.Move(temp, live, overwrite: false);
            ownsTemp = false;
            return true;
        }
        finally
        {
            if (ownsTemp)
            {
                try { File.Delete(temp); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    internal static bool TryRemoveMatchingFile(string path, string expectedHash, FileSecurity? expectedAccess = null,
        WindowsFileIdentity? expectedIdentity = null)
    {
        // Deny write and delete sharing while verifying the same object that will be removed.
        ManagedTransactionStorage.CheckPath(path);
        using var handle = OpenForDelete(ExtendedLocalPath(path), 0x80000000 | 0x00010000, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (handle.IsInvalid) return false;
        using var stream = new FileStream(handle, FileAccess.Read);
        var access = ManagedFilePermissions.ReadTrustedFileAccess(stream, path);
        if ((expectedIdentity is { } identity && WindowsFileIdentity.VerifyLocalFile(handle, path) != identity) ||
            (expectedAccess is not null && !ManagedFilePermissions.SameFileAccess(access, expectedAccess)) ||
            stream.Length > ManagedTransactionStorage.MaxFileBytes ||
            !SameHash(Convert.ToHexString(SHA256.HashData(stream)), expectedHash))
            return false;
        byte delete = 1;
        return DeleteByHandle(handle, 4, ref delete, 1);
    }

    internal static string ExtendedLocalPath(string path)
    {
        var full = Path.GetFullPath(path);
        if (full.StartsWith(@"\\", StringComparison.Ordinal))
            throw new IOException("A fixed local path is required for managed publication.");
        return @"\\?\" + full;
    }

    private static PlatformResult Conflict(string message) => PlatformResult.Fail(PlatformErrorKind.Conflict, message);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeFileHandle OpenForDelete(string path, uint access, uint sharing, IntPtr security, uint disposition, uint flags, IntPtr template);

    [LibraryImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteByHandle(SafeFileHandle file, int informationClass, ref byte disposition, uint size);
}
