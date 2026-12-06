using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.Supplychain;

/// <summary>Launch-time integrity gate (IC-10): re-hashes the installed dnscrypt-proxy.exe from a
/// pinned handle (FileShare.Read — no TOCTOU) and compares against the recorded post-verify SHA-256
/// with a fixed-time compare. Fail-closed: an exe with no record, or a hash mismatch, is REFUSED.
/// A fresh machine (no exe AND no record) passes — there is nothing to protect yet.</summary>
[SupportedOSPlatform("windows")]
public sealed class BinaryIntegrityGate
{
    private readonly ProtectedPaths _paths;
    private readonly InstalledBinaryRecordStore _record;

    public BinaryIntegrityGate(ProtectedPaths paths, InstalledBinaryRecordStore record)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(record);
        _paths = paths; _record = record;
    }

    public PlatformResult Verify() => Verify(out _);

    internal PlatformResult Verify(out InstalledBinaryRecord? verifiedRecord)
    {
        verifiedRecord = null;
        try
        {
            ManagedTransactionStorage.CheckPath(_paths.BaseDir);
            ManagedTransactionStorage.CheckPath(_paths.ProxyExeFile);
            var exeExists = File.Exists(_paths.ProxyExeFile);
            var rec = _record.Load();

            if (!exeExists && rec is null)
                return PlatformResult.Ok(); // fresh: nothing installed yet.
            if (!exeExists)
                return PlatformResult.Fail(PlatformErrorKind.NotFound, "recorded binary is missing.");
            ManagedFilePermissions.VerifyTrustedDirectory(_paths.BaseDir);
            if (rec is null)
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "installed binary has no integrity record (refusing to launch unverified exe).");
            if (rec.Sha256Hex is not { Length: 64 })
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "installed binary record has no valid SHA-256 digest.");

            _ = ManagedFilePermissions.ReadTrustedFileAccess(_paths.ProxyExeFile);
            string actual;
            using (var fs = new FileStream(_paths.ProxyExeFile, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
                actual = Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();

            var expected = rec.Sha256Hex.ToLowerInvariant();
            var equal = CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(actual),
                System.Text.Encoding.ASCII.GetBytes(expected));

            if (!equal)
                return PlatformResult.Fail(PlatformErrorKind.OperationFailed, "installed binary hash does not match the verified record.");
            if (rec.Tag != EasyCryptRouteProbe.CapableTag && File.Exists(_paths.ConfigFile))
            {
                ManagedTransactionStorage.CheckPath(_paths.ConfigFile);
                using var input = new FileStream(_paths.ConfigFile, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (input.Length > 8 * 1024 * 1024)
                    return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "The configuration is too large to verify engine compatibility.");
                using var reader = new StreamReader(input);
                var doc = TomlConfigDocument.Parse(reader.ReadToEnd());
                if (doc.GetRaw(EasyCryptEngineStatus.ModeKey) is not null)
                    return PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "The saved Easy Crypt policy requires its matching proxy engine.");
            }
            verifiedRecord = rec;
            return PlatformResult.Ok();
        }
        catch (IOException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
        catch (UnauthorizedAccessException ex) { return PlatformResult.Fail(PlatformErrorKind.OperationFailed, ex.Message); }
    }
}
