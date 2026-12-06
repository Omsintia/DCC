using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace DnsCryptControl.Core.Security;

/// <summary>Identity and timestamps of the open file itself, independent of later pathname changes.</summary>
[SupportedOSPlatform("windows")]
public readonly record struct WindowsFileIdentity(uint Volume, ulong Index, DateTime CreationUtc, DateTime ModifiedUtc)
{
    public static WindowsFileIdentity VerifyLocalFile(SafeFileHandle handle, string expectedPath)
    {
        var path = Path.GetFullPath(expectedPath);
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) throw new IOException("A fixed local file is required.");
        char[] name = new char[path.Length + 5];
        var length = GetFinalPathNameByHandle(handle, name, (uint)name.Length, 0);
        if (length == 0 || length >= name.Length || !MemoryExtensions.Equals(name.AsSpan(0, (int)length),
            (@"\\?\" + path).AsSpan(), StringComparison.OrdinalIgnoreCase) ||
            !GetFileInformationByHandle(handle, out var info) || info.Links != 1)
            throw new IOException("The open file does not match its expected local path.");
        return new(info.Volume, Combine(info.IndexHigh, info.IndexLow), ToUtc(info.Created), ToUtc(info.Written));
    }

    private static ulong Combine(uint high, uint low) => ((ulong)high << 32) | low;
    private static DateTime ToUtc(System.Runtime.InteropServices.ComTypes.FILETIME t) =>
        DateTime.FromFileTimeUtc((long)Combine((uint)t.dwHighDateTime, (uint)t.dwLowDateTime));

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    // Keep the cross-platform Core assembly free of unsafe code. The only output buffer is the
    // caller-allocated char array, sized for the precise expected path.
    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, [Out] char[] name, uint length, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
}
