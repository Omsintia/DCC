using System.Buffers.Binary;
using DnsCryptControl.Platform;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace DnsCryptControl.Service.PostQuantum;

internal sealed record CertificateProbeResult(PostQuantumState State, DateTimeOffset? ValidUntil = null);

internal static class DnsCryptCertificates
{
    // 2.1.20 pqProfileExtension(): PQD, extension version, construction, KDF, AEAD,
    // X-Wing public key (1216) and ciphertext (1120) lengths, in network byte order.
    private static ReadOnlySpan<byte> PqProfile => [0x50, 0x51, 0x44, 1, 0, 3, 1, 1, 4, 0xc0, 4, 0x60];
    internal const int MaxCertificates = 64;

    internal static bool IsSigningKey(byte[] key) => key.Length == 32 && Ed25519.ValidatePublicKeyFull(key, 0);

    internal static CertificateProbeResult Select(byte[] signingKey, IReadOnlyList<byte[]> certificates, DateTimeOffset now, CancellationToken ct = default)
    {
        if (certificates.Count is 0 or > MaxCertificates || !IsSigningKey(signingKey))
            return new(PostQuantumState.Unreachable);

        var second = now.ToUnixTimeSeconds();
        long recheck = long.MaxValue;
        uint highestSerial = 0;
        ushort selected = 0;
        bool offersPq = false;
        foreach (var cert in certificates)
        {
            ct.ThrowIfCancellationRequested();
            if (cert.Length is < 124 or > ushort.MaxValue || !cert.AsSpan(0, 4).SequenceEqual("DNSC"u8)) continue;
            ushort construction = BinaryPrimitives.ReadUInt16BigEndian(cert.AsSpan(4));
            if (construction is < 1 or > 3) continue;
            var pq = construction == 3;
            if (pq && (cert.Length < 1320 || !cert.AsSpan(1308, 12).SequenceEqual(PqProfile))) continue;
            var fields = cert.AsSpan(pq ? 1296 : 112);
            var serial = BinaryPrimitives.ReadUInt32BigEndian(fields);
            var from = BinaryPrimitives.ReadUInt32BigEndian(fields[4..]);
            var until = BinaryPrimitives.ReadUInt32BigEndian(fields[8..]);
            if (from >= until || second > until) continue;
            // All bytes after the signature are signed, including any trailing extensions.
            if (!Ed25519.Verify(cert, 8, signingKey, 0, cert, 72, cert.Length - 72)) continue;
            if (second < from)
            {
                recheck = Math.Min(recheck, from);
                continue;
            }

            recheck = Math.Min(recheck, until);
            offersPq |= pq;
            if (serial > highestSerial || (serial == highestSerial && construction >= selected))
            {
                highestSerial = serial;
                selected = construction;
            }
        }
        if (selected == 0) return new(PostQuantumState.Unreachable);
        var state = selected == 3 ? PostQuantumState.UsesPostQuantum :
            offersPq ? PostQuantumState.OffersButNotSelected : PostQuantumState.ClassicOnly;
        return new(state, DateTimeOffset.FromUnixTimeSeconds(recheck));
    }
}
