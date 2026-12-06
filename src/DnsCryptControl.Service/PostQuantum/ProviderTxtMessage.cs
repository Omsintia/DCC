using System.Buffers.Binary;

namespace DnsCryptControl.Service.PostQuantum;

/// <summary>The one DNS question used for DNSCrypt certificate inspection: IN TXT for the
/// stamp's provider name. RR character-strings contain binary certificate fragments.</summary>
internal static class ProviderTxtMessage
{
    // dnscrypt-proxy 2.1.20 common.go ReadPrefixed: MinDNSPacketSize..MaxDNSPacketSize-1.
    internal const int MinFrameBytes = 17, MaxFrameBytes = 4095;
    private const ushort Txt = 16, Internet = 1, Cname = 5, Opt = 41;

    internal static byte[]? Question(string? provider, ushort transactionId)
    {
        if (string.IsNullOrEmpty(provider) || provider.Length > 254) return null;
        var name = provider.EndsWith('.') ? provider[..^1] : provider;
        if (name.Length is 0 or > 253) return null;
        var query = new byte[12 + name.Length + 2 + 4];
        BinaryPrimitives.WriteUInt16BigEndian(query, transactionId);
        query[2] = 1; // standard question with recursion desired
        query[5] = 1;
        int at = 12;
        foreach (var label in name.Split('.'))
        {
            if (label.Length is 0 or > 63) return null;
            query[at++] = (byte)label.Length;
            foreach (var c in label)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_')) return null;
                query[at++] = (byte)c;
            }
        }
        at++; // root label
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(at), Txt);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(at + 2), Internet);
        return query;
    }

    internal static bool TryReadCertificates(ReadOnlySpan<byte> query, ReadOnlySpan<byte> packet, out List<byte[]> certificates)
    {
        certificates = [];
        if (query.Length < MinFrameBytes || packet.Length is < MinFrameBytes or > MaxFrameBytes || !packet[..2].SequenceEqual(query[..2])) return false;
        int flags = U16(packet, 2);
        // Match standard response, opcode zero, complete answer, reserved Z bit clear, NOERROR.
        if ((flags & 0x8000) == 0 || (flags & (0x7800 | 0x0200 | 0x0040 | 0x000f)) != 0 || U16(packet, 4) != 1) return false;
        int answers = U16(packet, 6), authority = U16(packet, 8), additional = U16(packet, 10);
        int records = answers + authority + additional;
        if (answers == 0 || records > 256) return false;
        int q = 12, pos = 12;
        if (!ReadName(query, ref q, out var provider) || !ReadName(packet, ref pos, out var echoed) || provider != echoed ||
            q + 4 != query.Length || U16(query, q) != Txt || U16(query, q + 2) != Internet ||
            pos + 4 > packet.Length || U16(packet, pos) != Txt || U16(packet, pos + 2) != Internet)
            return false;
        pos += 4;

        Dictionary<string, string> aliases = new(StringComparer.Ordinal);
        List<(string Owner, byte[] Text)> texts = [];
        bool sawOpt = false;
        for (int i = 0; i < records; i++)
        {
            if (!ReadName(packet, ref pos, out var owner) || pos + 10 > packet.Length) return false;
            int type = U16(packet, pos), cls = U16(packet, pos + 2), size = U16(packet, pos + 8);
            if (type == Opt)
            {
                // An OPT pseudo-record's TTL high byte extends the response code.
                if (sawOpt || i < answers + authority || owner != "00" || packet[pos + 4] != 0 || packet[pos + 5] != 0) return false;
                sawOpt = true;
            }
            pos += 10;
            if (pos + size > packet.Length) return false;
            if (i < answers && cls == Internet)
            {
                if (type == Cname)
                {
                    int end = pos;
                    if (!ReadName(packet, ref end, out var target) || end != pos + size ||
                        (aliases.TryGetValue(owner, out var previous) && previous != target)) return false;
                    aliases[owner] = target;
                }
                else if (type == Txt)
                {
                    if (texts.Count >= DnsCryptCertificates.MaxCertificates ||
                        !ReadText(packet.Slice(pos, size), out var data)) return false;
                    texts.Add((owner, data));
                }
            }
            pos += size;
        }
        if (pos != packet.Length) return false;
        // Follow aliases only within this answer. Resolving another name or opening another
        // connection would exceed the approved stamp's endpoint.
        var terminal = provider;
        for (int hops = 0; aliases.TryGetValue(terminal, out var next); hops++)
        {
            if (hops >= 16) return false;
            terminal = next;
        }
        foreach (var txt in texts)
            if (txt.Owner == terminal) certificates.Add(txt.Text);
        return certificates.Count != 0;
    }

    private static ushort U16(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt16BigEndian(data[offset..]);

    private static bool ReadText(ReadOnlySpan<byte> rdata, out byte[] text)
    {
        text = [];
        if (rdata.IsEmpty) return false;
        int length = 0;
        for (int i = 0; i < rdata.Length;)
        {
            int chunk = rdata[i++];
            if (chunk > rdata.Length - i) return false;
            length += chunk;
            i += chunk;
        }
        text = new byte[length];
        int at = 0;
        for (int i = 0; i < rdata.Length;)
        {
            int chunk = rdata[i++];
            rdata.Slice(i, chunk).CopyTo(text.AsSpan(at));
            at += chunk;
            i += chunk;
        }
        return true;
    }

    // Canonical length-prefixed label bytes distinguish a literal dot in a label from a separator.
    // Compression pointers refer backwards; the limits bound cycles, work and expansion.
    private static bool ReadName(ReadOnlySpan<byte> packet, ref int pos, out string key)
    {
        key = "";
        Span<byte> name = stackalloc byte[255];
        int cur = pos, used = 0, resume = -1, pointers = 0;
        while (cur < packet.Length)
        {
            int start = cur;
            byte length = packet[cur++];
            if ((length & 0xc0) == 0xc0)
            {
                if (cur >= packet.Length || ++pointers > 32) return false;
                int target = ((length & 0x3f) << 8) | packet[cur++];
                if (target < 12 || target >= start) return false;
                if (resume < 0) resume = cur;
                cur = target;
                continue;
            }
            if (length > 63 || cur + length > packet.Length || used + length + 1 > name.Length) return false;
            name[used++] = length;
            if (length == 0)
            {
                key = Convert.ToHexString(name[..used]);
                pos = resume >= 0 ? resume : cur;
                return true;
            }
            for (int i = 0; i < length; i++)
            {
                byte c = packet[cur++];
                name[used++] = c is >= (byte)'A' and <= (byte)'Z' ? (byte)(c + 32) : c;
            }
        }
        return false;
    }
}
