using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace DnsCryptControl.Service.Windows;

[SupportedOSPlatform("windows")]
internal static partial class WindowsIpInterfaces
{
    internal static List<(NetworkInterface Interface, IpBindings Bindings)> Observe()
    {
        var ipv4 = BoundAdapterIds(AddressFamily.InterNetwork);
        var ipv6 = BoundAdapterIds(AddressFamily.InterNetworkV6);
        var adapters = new List<(NetworkInterface, IpBindings)>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            var bindings = IpBindings.None;
            if (Guid.TryParse(adapter.Id, out var id))
            {
                if (ipv4.Remove(id)) bindings |= IpBindings.IPv4;
                if (ipv6.Remove(id)) bindings |= IpBindings.IPv6;
            }
            adapters.Add((adapter, bindings));
        }

        if (ipv4.Count != 0 || ipv6.Count != 0)
            throw new InvalidDataException("Windows IP bindings changed during the adapter query.");
        return adapters;
    }

    private static HashSet<Guid> BoundAdapterIds(AddressFamily family)
    {
        const uint SkipAddressLists = 0x000F;
        const uint ErrorBufferOverflow = 111;
        const uint ErrorNoData = 232;
        uint size = 15_000;

        // Without INCLUDE_ALL_INTERFACES, Windows returns only adapters bound to this IP family.
        // .NET 10's managed inventory also includes unbound NDIS filters.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(checked((int)size));
            try
            {
                var result = GetAdaptersAddresses((uint)family, SkipAddressLists, 0, buffer, ref size);
                if (result == ErrorBufferOverflow) continue;
                if (result == ErrorNoData) return [];
                if (result != 0) throw new NetworkInformationException((int)result);

                var ids = new HashSet<Guid>();
                for (var node = buffer; node != 0;)
                {
                    var header = Marshal.PtrToStructure<AdapterHeader>(node);
                    if (header.Length < Marshal.SizeOf<AdapterHeader>() ||
                        !Guid.TryParse(Marshal.PtrToStringAnsi(header.Name), out var id) || id == Guid.Empty)
                        throw new InvalidDataException("Windows returned an invalid IP adapter identity.");
                    ids.Add(id);
                    node = header.Next;
                }
                return ids;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        throw new InvalidDataException("Windows IP adapter inventory did not stabilize.");
    }

    // The leading fields of IP_ADAPTER_ADDRESSES, independent of trailing structure versions.
    [StructLayout(LayoutKind.Sequential)]
    private struct AdapterHeader
    {
        public uint Length;
        public uint Index;
        public nint Next;
        public nint Name;
    }

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetAdaptersAddresses(uint family, uint flags, nint reserved, nint buffer, ref uint size);
}
