using System.Globalization;
using System.IO;
using System.Text;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Platform;

namespace DnsCryptControl.UI.Services;

/// <summary>Reads only an opted-in, confined operational log. Retains resolver names for one proxy process.</summary>
internal sealed class ProxyPostQuantumLog(string directory)
{
    private const int TailBytes = 256 * 1024;
    private readonly HashSet<string> _confirmed = new(StringComparer.OrdinalIgnoreCase);
    private DateTimeOffset? _started;
    private string? _path;
    private long _length = -1;
    private WindowsFileIdentity? _file;
    private long _freshFrom;
    private long _runOffset;

    internal IReadOnlySet<string> Read(string? configuredPath, DateTimeOffset? started, DateTimeOffset now, ProxyLogStart? anchor = null)
    {
        var path = LogFilePathGuard.ConfineToBase(configuredPath, directory);
        if (!string.Equals(path, Path.Combine(directory, "dnscrypt-proxy.log"), StringComparison.OrdinalIgnoreCase))
            path = null;
        if (_started != started || !string.Equals(_path, path, StringComparison.OrdinalIgnoreCase))
        {
            _confirmed.Clear();
            _started = started;
            _path = path;
            _file = null;
            _length = -1;
        }
        if (path is null || started is null) return _confirmed;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var file = WindowsFileIdentity.VerifyLocalFile(stream.SafeFileHandle, path);
            long length = stream.Length;
            if (file.ModifiedUtc < started.Value.UtcDateTime)
            {
                _confirmed.Clear();
                _file = file;
                _length = length;
                _runOffset = _freshFrom = length;
                return _confirmed;
            }
            if (length == _length && _file == file) return _confirmed;
            if (_file is not { } prior || file.Volume != prior.Volume || file.Index != prior.Index ||
                file.CreationUtc != prior.CreationUtc || length < _length || file.ModifiedUtc < prior.ModifiedUtc)
            {
                _confirmed.Clear();
                _runOffset = 0;
                _freshFrom = file.CreationUtc >= started.Value.UtcDateTime ? 0 : length;
                if (anchor is { Offset: >= 0 } && anchor.GenerationUtc == started.Value &&
                    anchor.Volume == file.Volume && anchor.FileIndex == file.Index)
                    _runOffset = _freshFrom = anchor.Offset <= length ? anchor.Offset : 0; // truncated after the old service stopped
            }
            _file = file;
            _length = length;
            long offset = Math.Max(0, length - TailBytes);
            stream.Position = offset;
            var bytes = new byte[(int)(length - offset)];
            stream.ReadExactly(bytes);
            int pos = offset == 0 ? 0 : Array.IndexOf(bytes, (byte)'\n') + 1;
            if (offset > 0 && pos == 0) return _confirmed;
            while (pos < bytes.Length)
            {
                int lf = Array.IndexOf(bytes, (byte)'\n', pos);
                if (lf < 0) break; // A partial record is never evidence.
                // A wall-clock correction can leave a previous process's records dated after this
                // one's start. Its verified file offset takes precedence over those timestamps.
                if (offset + pos >= _runOffset)
                {
                    var line = Encoding.UTF8.GetString(bytes, pos, lf - pos).TrimEnd('\r');
                    Observe(line, started.Value, now, offset + pos >= _freshFrom, _confirmed);
                }
                pos = lf + 1;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            _confirmed.Clear();
            _file = null;
            _length = -1;
        }
        return _confirmed;
    }

    internal static void Observe(string line, DateTimeOffset started, DateTimeOffset now, bool observedAfterStart, HashSet<string> names)
    {
        const string suffix = "] using the post-quantum X-Wing key exchange";
        long startSecond = started.ToUnixTimeSeconds();
        if (line.Length < 32 || line[0] != '[' ||
            !line.AsSpan(20).StartsWith("] [NOTICE] ", StringComparison.Ordinal) ||
            !DateTime.TryParseExact(line.AsSpan(1, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.None, out var local) || TimeZoneInfo.Local.IsInvalidTime(local) || TimeZoneInfo.Local.IsAmbiguousTime(local)) return;
        var stamp = new DateTimeOffset(local, TimeZoneInfo.Local.GetUtcOffset(local));
        if (stamp.ToUnixTimeSeconds() < startSecond || stamp > now) return;
        var text = line.AsSpan(31);
        if (text.SequenceEqual("dnscrypt-proxy 2.1.20") || text.SequenceEqual("dnscrypt-proxy 2.1.21"))
        {
            names.Clear();
            return;
        }
        // Log timestamps have one-second precision. Only accept startup-second events
        // from bytes known to have been written after this generation started.
        if (stamp.ToUnixTimeSeconds() == startSecond && !observedAfterStart) return;
        if (text.Length <= suffix.Length + 1 || text[0] != '[' || !text.EndsWith(suffix, StringComparison.Ordinal)) return;
        var name = text[1..^suffix.Length].ToString();
        if (ServerNamePolicy.IsAllowedName(name) && names.Count < 4096) names.Add(name);
    }
}
