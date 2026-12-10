using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;
using Tomlyn;
using Tomlyn.Model;

namespace DnsCryptControl.Service.Windows;

/// <summary>Load a candidate name list with the authenticated engine before replacing live files.
/// In 2.1.20 and 2.1.21, -show-certs skips listener setup but runs InitPluginsGlobals before exiting.
/// Offline mode supplies no sources or servers to contact. The ordinary -check exits too early.</summary>
[SupportedOSPlatform("windows")]
internal sealed class NameListPreflight
{
    private const string RuleName = "rules.txt";
    private const string ConfigName = "check.toml";
    private readonly ProtectedPaths _paths;
    private readonly BinaryIntegrityGate _integrity;

    internal NameListPreflight(ProtectedPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _paths = paths;
        _integrity = new BinaryIntegrityGate(paths, new InstalledBinaryRecordStore(paths.InstalledBinaryRecordFile));
    }

    internal PlatformResult Check(RuleFileKind kind, string text, TomlConfigDocument config)
    {
        if (config.HasErrors)
            return Failure("The configuration cannot be read. Repair its TOML before saving regex rules.");

        try
        {
            // Keep the authenticated file pinned against writes/replacement through process exit.
            using var pinned = File.OpenRead(_paths.ProxyExeFile);
            var verified = VerifyEngine();
            if (!verified.Success) return verified;

            var probeConfig = BuildConfig(kind, config);
            Directory.CreateDirectory(_paths.StateDir);
            if ((File.GetAttributes(_paths.StateDir) & FileAttributes.ReparsePoint) != 0)
                return Failure("The validation directory cannot be a link.");
            var directory = Directory.CreateDirectory(Path.Combine(_paths.StateDir, $"rule-check-{Guid.NewGuid():N}"));
            var rulePath = Path.Combine(directory.FullName, RuleName);
            var configPath = Path.Combine(directory.FullName, ConfigName);
            try
            {
                File.WriteAllText(rulePath, text);
                File.WriteAllText(configPath, probeConfig);
                return Run(directory.FullName, configPath, kind);
            }
            finally
            {
                File.Delete(configPath);
                File.Delete(rulePath);
                directory.Delete();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            return Failure($"Could not validate the name list: {ex.Message}");
        }
    }

    internal PlatformResult VerifyEngine()
    {
        var verified = _integrity.Verify(out var record);
        if (!verified.Success) return Failure(verified.Message ?? "Proxy integrity verification failed.");
        return record?.Tag is "2.1.20" or "v2.1.20" or "2.1.21" or "v2.1.21" or EasyCryptRouteProbe.CapableTag
            ? PlatformResult.Ok()
            : Failure("Regex validation requires a verified dnscrypt-proxy 2.1.20 or 2.1.21 engine.");
    }

    internal static string BuildConfig(RuleFileKind kind, TomlConfigDocument live)
    {
        string family = kind switch
        {
            RuleFileKind.BlockedNames => "blocked_names",
            RuleFileKind.AllowedNames => "allowed_names",
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        var settings = new TomlTable
        {
            ["offline_mode"] = true,
            ["listen_addresses"] = new TomlArray(),
            ["ignore_system_dns"] = true,
            ["netprobe_timeout"] = 0L,
            ["enable_hot_reload"] = false,
            ["bootstrap_resolvers"] = new TomlArray { "127.0.0.1:9" },
            [family] = new TomlTable { [family + "_file"] = RuleName },
        };
        // The schedules table is the only piece of the live configuration needed by LoadNameList.
        // Serialize it as data so quoted schedule names cannot introduce other config sections.
        if (live.GetRaw("schedules") is { } schedules)
            settings["schedules"] = schedules;
        return TomlSerializer.Serialize(settings);
    }

    private PlatformResult Run(string directory, string configPath, RuleFileKind kind)
    {
        var start = new ProcessStartInfo(_paths.ProxyExeFile)
        {
            WorkingDirectory = directory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.ArgumentList.Add("-config");
        start.ArgumentList.Add(configPath);
        start.ArgumentList.Add("-show-certs");
        using var process = Process.Start(start);
        if (process is null) return Failure("Could not start the verified engine.");
        using var stdout = process.StandardOutput;
        using var stderr = process.StandardError;
        using var stopReading = new CancellationTokenSource();
        var diagnostics = new EngineOutput(kind, stdout.BaseStream, stderr, stopReading.Token);
        try
        {
            if (!process.WaitForExit(10_000))
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                process.WaitForExit(1500);
                return Failure("The engine timed out while checking this name list.");
            }
            return diagnostics.AfterExitAsync(process.ExitCode, TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        finally
        {
            stopReading.Cancel();
        }
    }

    // dlog writes a single timestamped LF-terminated record to stderr. Drain both streams from
    // launch, keeping only the bounded prefix of the current record and the compilation outcome.
    internal sealed class EngineOutput
    {
        private enum Stage { WaitingForList, Loading, Compiled, Rejected, Inconclusive }
        private readonly RuleFileKind _kind;
        private readonly Task<bool> _drained;
        private Stage _stage;
        private string? _rejection;

        internal EngineOutput(RuleFileKind kind, Stream stdout, TextReader stderr, CancellationToken token)
        {
            _kind = kind;
            _drained = DrainAsync(stdout, stderr, token);
        }

        internal async Task<PlatformResult> AfterExitAsync(int exitCode, TimeSpan drainTimeout)
        {
            try
            {
                if (!await _drained.WaitAsync(drainTimeout).ConfigureAwait(false))
                    return Failure("Could not read the offline engine diagnostics.");
            }
            catch (TimeoutException)
            {
                return Failure("The offline engine diagnostic streams did not close.");
            }
            return (exitCode, _stage) switch
            {
                (0, Stage.Compiled) => PlatformResult.Ok(),
                (255, Stage.Rejected) => PlatformResult.Fail(PlatformErrorKind.InvalidArgument, _rejection!),
                _ => Failure($"The offline engine check was inconclusive (exit {exitCode})."),
            };
        }

        private async Task<bool> DrainAsync(Stream stdout, TextReader stderr, CancellationToken token)
        {
            try
            {
                await Task.WhenAll(stdout.CopyToAsync(Stream.Null, token), ReadStderrAsync(stderr, token)).ConfigureAwait(false);
                return true;
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                return false;
            }
        }

        private async Task ReadStderrAsync(TextReader reader, CancellationToken token)
        {
            var buffer = new char[2048];
            var prefix = new char[1024];
            var used = 0;
            var truncated = false;
            int count;
            while ((count = await reader.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) != 0)
            {
                var offset = 0;
                while (offset < count)
                {
                    var newline = Array.IndexOf(buffer, '\n', offset, count - offset);
                    var end = newline < 0 ? count : newline;
                    var length = end - offset;
                    var take = Math.Min(length, prefix.Length - used);
                    Array.Copy(buffer, offset, prefix, used, take);
                    used += take;
                    truncated |= take < length;
                    if (newline < 0) break;
                    ObserveRecord(prefix.AsSpan(0, used), truncated);
                    used = 0;
                    truncated = false;
                    offset = newline + 1;
                }
            }
            if (used != 0) _stage = Stage.Inconclusive; // truncated final record
        }

        private void ObserveRecord(ReadOnlySpan<char> record, bool truncated)
        {
            const string blocked = "[NOTICE] Loading the set of blocking rules from [rules.txt]";
            const string allowed = "[NOTICE] Loading the set of allowed names from [rules.txt]";
            if (_stage == Stage.Inconclusive || record.Length <= 22 || record[0] != '[' || record[20] != ']' || record[21] != ' ')
                return;
            if (!DateTime.TryParseExact(record.Slice(1, 19), "yyyy-MM-dd HH:mm:ss",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                return;
            var message = record[22..];
            if (!truncated && message.EndsWith("\r", StringComparison.Ordinal)) message = message[..^1];
            if (!truncated && (message.SequenceEqual(blocked) || message.SequenceEqual(allowed)))
            {
                var expected = _kind == RuleFileKind.BlockedNames ? blocked : allowed;
                _stage = _stage == Stage.WaitingForList && message.SequenceEqual(expected) ? Stage.Loading : Stage.Inconclusive;
            }
            else if (!truncated && message.SequenceEqual("[NOTICE] Hot reload is disabled"))
            {
                _stage = _stage == Stage.Loading ? Stage.Compiled : Stage.Inconclusive;
            }
            else if (message.StartsWith("[FATAL] ", StringComparison.Ordinal))
            {
                _rejection = _stage == Stage.Loading ? FormatRejection(message, truncated) : null;
                _stage = _rejection is null ? Stage.Inconclusive : Stage.Rejected;
            }
        }

        private string? FormatRejection(ReadOnlySpan<char> message, bool truncated)
        {
            const string fatal = "[FATAL] rules.txt:";
            if (!message.StartsWith(fatal, StringComparison.Ordinal)) return null;
            var body = message[fatal.Length..];
            var separator = body.IndexOf(": ", StringComparison.Ordinal);
            if (separator < 1 || !int.TryParse(body[..separator], NumberStyles.None,
                    CultureInfo.InvariantCulture, out var line) || line < 1)
                return null;
            var reason = body[(separator + 2)..].Trim();
            if (reason.IsEmpty || reason.Contains('\r')) return null;
            const int reasonLimit = 512;
            var suffix = truncated || reason.Length > reasonLimit ? "..." : "";
            var family = _kind == RuleFileKind.BlockedNames ? "Blocked names" : "Allowed names";
            return $"{family}, line {line}: {reason[..Math.Min(reason.Length, reasonLimit)]}{suffix}";
        }
    }

    private static PlatformResult Failure(string message) => PlatformResult.Fail(PlatformErrorKind.OperationFailed, message);
}
