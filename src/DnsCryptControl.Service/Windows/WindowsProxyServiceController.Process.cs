using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Service.Windows;

public sealed partial class WindowsProxyServiceController
{
    private ProxyLogStart? _logStart;

    public ProxyLogStart? GetLogStart(DateTimeOffset? generation)
    {
        var anchor = Volatile.Read(ref _logStart);
        return anchor?.GenerationUtc == generation ? anchor : null;
    }

    private (DateTimeOffset, uint, ulong, long)? CaptureLogEnd()
    {
        // The old service has stopped. Capture metadata only, before the new process can
        // append a NOTICE in its first second. The UI ties these offsets to the opened file.
        var path = Path.Combine(Path.GetDirectoryName(_exePath)!, "dnscrypt-proxy.log");
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var identity = WindowsFileIdentity.VerifyLocalFile(file.SafeFileHandle, path);
            return (DateTimeOffset.UtcNow, identity.Volume, identity.Index, file.Length);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { return null; }
    }

    // SERVICE_STATUS_PROCESS consists of nine DWORDs. SCM only guarantees a valid PID in
    // the Running state. Check it again after opening the process so a restart fails closed.
    public DateTimeOffset? GetRunningSinceUtc()
    {
        try
        {
            using var service = new ServiceController(_serviceName);
            if (!TryGetRunningPid(service.ServiceHandle, out int pid)) return null;
            using var process = Process.GetProcessById(pid);
            if (!string.Equals(process.MainModule?.FileName, _exePath, StringComparison.OrdinalIgnoreCase)) return null;
            var started = new DateTimeOffset(process.StartTime.ToUniversalTime());
            return TryGetRunningPid(service.ServiceHandle, out int current) && current == pid && !process.HasExited ? started : null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or Win32Exception or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool TryGetRunningPid(SafeHandle service, out int pid)
    {
        Span<int> status = stackalloc int[9];
        pid = 0;
        if (!QueryServiceStatusEx(service, 0, status, status.Length * sizeof(int), out _) ||
            status[1] != (int)ServiceControllerStatus.Running || status[7] <= 0) return false;
        pid = status[7];
        return true;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatusEx(SafeHandle service, int infoLevel, Span<int> buffer,
        int bufferBytes, out int bytesNeeded);
}
