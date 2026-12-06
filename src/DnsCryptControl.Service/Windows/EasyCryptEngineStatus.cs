using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Service.State;

namespace DnsCryptControl.Service.Windows;

internal sealed record EasyCryptEngineStatus(string State, string? Resolver)
{
    internal const string ModeKey = "easy_crypt_mode";
    internal const string Required = "require_xwing";
    internal const string Preferred = "prefer_xwing";
    internal const string FileName = "easy-crypt-state.json";
    private const int MaximumBytes = 4096;

    internal static string? Mode(TomlConfigDocument doc) =>
        doc.TryGetString(ModeKey, out var mode) && mode is Required or Preferred ? mode : null;

    internal static EasyCryptEngineStatus? Parse(string json, int pid, string hash, string mode,
        DateTimeOffset started, DateTimeOffset now)
    {
        if (json.Length > MaximumBytes) return null;
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.GetProperty("version").GetInt32() != 1 ||
                root.GetProperty("pid").GetInt32() != pid ||
                !string.Equals(root.GetProperty("configSha256").GetString(), hash, StringComparison.OrdinalIgnoreCase) ||
                root.GetProperty("mode").GetString() != mode ||
                !DateTimeOffset.TryParse(root.GetProperty("updatedUtc").GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.RoundtripKind, out var updated) ||
                updated < started || updated < now.AddSeconds(-15) || updated > now.AddSeconds(2))
                return null;
            var state = root.GetProperty("state").GetString();
            if (state is not ("checking" or "blocked" or "xwing" or "classic") ||
                (state == "classic" && mode != Preferred))
                return null;
            string? resolver = root.TryGetProperty("resolver", out var selected) ? selected.GetString() : null;
            if (state is "xwing" or "classic" && (resolver is null || !ServerNamePolicy.IsAllowedName(resolver)))
                return null;
            return new(state, resolver);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or KeyNotFoundException)
        {
            return null;
        }
    }

    internal static EasyCryptEngineStatus? Read(string directory, int pid, string hash, string mode, DateTimeOffset started)
    {
        try
        {
            var path = Path.Combine(directory, FileName);
            ManagedTransactionStorage.CheckPath(path);
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length is <= 0 or > MaximumBytes) return null;
            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            return Parse(Encoding.UTF8.GetString(bytes), pid, hash, mode, started, DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }
}

[SupportedOSPlatform("windows")]
internal sealed class EasyCryptLiveStatus(ProtectedPaths paths)
{
    internal (string? State, bool? AllowsClassic) Read(DateTimeOffset? started)
    {
        string? mode = null;
        try
        {
            ManagedTransactionStorage.CheckPath(paths.ConfigFile);
            using var file = new FileStream(paths.ConfigFile, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is <= 0 or > 1024 * 1024) return (null, null);
            var bytes = new byte[(int)file.Length];
            file.ReadExactly(bytes);
            mode = EasyCryptEngineStatus.Mode(TomlConfigDocument.Parse(Encoding.UTF8.GetString(bytes).TrimStart('\ufeff')));
            if (mode is null) return (null, null);
            if (started is null) return ("checking", mode == EasyCryptEngineStatus.Preferred);
            ManagedFilePermissions.VerifyTrustedDirectory(paths.BaseDir);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var proofPath = Path.Combine(paths.BaseDir, EasyCryptEngineStatus.FileName);
            ManagedTransactionStorage.CheckPath(proofPath);
            using var proof = new FileStream(proofPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            WindowsFileIdentity.VerifyLocalFile(proof.SafeFileHandle, proofPath);
            if (proof.Length is <= 0 or > 4096) return ("checking", mode == EasyCryptEngineStatus.Preferred);
            var body = new byte[(int)proof.Length];
            proof.ReadExactly(body);
            var json = Encoding.UTF8.GetString(body);
            using var document = JsonDocument.Parse(json);
            var pid = document.RootElement.GetProperty("pid").GetInt32();
            using var process = Process.GetProcessById(pid);
            if (process.StartTime.ToUniversalTime().Ticks != started.Value.UtcTicks ||
                !string.Equals(process.MainModule?.FileName, paths.ProxyExeFile, StringComparison.OrdinalIgnoreCase))
                return ("checking", mode == EasyCryptEngineStatus.Preferred);
            var status = EasyCryptEngineStatus.Parse(json, pid, hash, mode, started.Value, DateTimeOffset.UtcNow);
            return (status?.State ?? "checking", mode == EasyCryptEngineStatus.Preferred);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
                                   InvalidOperationException or Win32Exception or JsonException or KeyNotFoundException or FormatException)
        {
            return mode is null ? (null, null) : ("checking", mode == EasyCryptEngineStatus.Preferred);
        }
    }
}
