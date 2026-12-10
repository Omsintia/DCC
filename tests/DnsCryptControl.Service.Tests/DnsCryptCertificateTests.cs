using System.Buffers.Binary;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.PostQuantum;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace DnsCryptControl.Service.Tests;

public class DnsCryptCertificateTests
{
    private static readonly Ed25519PrivateKeyParameters TestKey = new(
        Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), 0);
    internal static byte[] ProviderKey => TestKey.GeneratePublicKey().GetEncoded();
    internal static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(2_000_000_000);

    internal static byte[] Signed(int construction, uint serial, uint from = 1_900_000_000, uint until = 2_100_000_000,
        Action<byte[]>? beforeSign = null, int extra = 0)
    {
        // Offsets independently specified in dnscrypt-proxy 2.1.20 dnscrypt_certs.go. The fake
        // resolver key is only payload for the signing test; no key exchange takes place.
        bool pq = construction == 3;
        var cert = new byte[(pq ? 1320 : 124) + extra];
        "DNSC"u8.CopyTo(cert);
        BinaryPrimitives.WriteUInt16BigEndian(cert.AsSpan(4), (ushort)construction);
        for (int i = 72; i < (pq ? 1296 : 112); i++) cert[i] = (byte)(i % 251);
        var fields = cert.AsSpan(pq ? 1296 : 112);
        BinaryPrimitives.WriteUInt32BigEndian(fields, serial);
        BinaryPrimitives.WriteUInt32BigEndian(fields[4..], from);
        BinaryPrimitives.WriteUInt32BigEndian(fields[8..], until);
        if (pq) Convert.FromHexString("505144010003010104c00460").CopyTo(cert, 1308);
        beforeSign?.Invoke(cert);
        var signer = new Ed25519Signer();
        signer.Init(true, TestKey);
        signer.BlockUpdate(cert, 72, cert.Length - 72);
        signer.GenerateSignature().CopyTo(cert, 8);
        return cert;
    }

    [Theory]
    [InlineData(1, PostQuantumState.ClassicOnly)]
    [InlineData(2, PostQuantumState.ClassicOnly)]
    [InlineData(3, PostQuantumState.UsesPostQuantum)]
    public void Verified_supported_certificates_remain_valid_at_both_endpoints(int construction, PostQuantumState expected)
    {
        var certificate = Signed(construction, 0, 2_000_000_000, 2_000_000_002, extra: 8);
        Assert.Equal(expected, DnsCryptCertificates.Select(ProviderKey, [certificate], Now).State);
        Assert.Equal(expected, DnsCryptCertificates.Select(ProviderKey, [certificate], Now.AddSeconds(2)).State);
        Assert.Equal(PostQuantumState.Unreachable, DnsCryptCertificates.Select(ProviderKey, [certificate], Now.AddSeconds(3)).State);
    }

    [Theory]
    [InlineData(99, PostQuantumState.OffersButNotSelected)]
    [InlineData(100, PostQuantumState.UsesPostQuantum)]
    [InlineData(101, PostQuantumState.UsesPostQuantum)]
    public void Rollover_selection_is_serial_first_then_construction_in_any_order(int pqSerial, PostQuantumState expected)
    {
        var classic = Signed(2, 100);
        var pq = Signed(3, (uint)pqSerial);
        foreach (var items in new[] { new[] { pq, classic }, new[] { classic, pq } })
            Assert.Equal(expected, DnsCryptCertificates.Select(ProviderKey, items, Now).State);
    }

    [Fact]
    public void Trust_rejects_bad_signatures_keys_PQ_profiles_and_wrong_or_expired_layouts()
    {
        var forged = Signed(3, uint.MaxValue, extra: 8);
        forged[^1] ^= 1;
        byte[][] invalid = [forged, Signed(3, 9, beforeSign: c => c[1315] ^= 1), Signed(3, 9)[..1319],
            Signed(42, 9), Signed(2, 9, 100, 100), Signed(2, 9, 100, 200), Signed(2, 9, 2_010_000_000, 2_020_000_000)];
        Assert.Equal(PostQuantumState.Unreachable, DnsCryptCertificates.Select(ProviderKey, invalid, Now).State);
        Assert.Equal(PostQuantumState.ClassicOnly, DnsCryptCertificates.Select(ProviderKey, [.. invalid, Signed(1, 1)], Now).State);
        Assert.Equal(PostQuantumState.Unreachable, DnsCryptCertificates.Select(new byte[32], [Signed(3, 9)], Now).State);
    }

    [Fact]
    public void Cache_lifetime_stops_at_first_valid_expiry_or_authenticated_future_activation()
    {
        var classic = Signed(2, 8, until: 2_000_000_700);
        var pq = Signed(3, 9, until: 2_000_000_500);
        var future = Signed(2, 11, from: 2_000_000_040);
        var wrong = Signed(3, 12, until: 2_000_000_010);
        wrong[8] ^= 1;
        Assert.Equal(Now.AddSeconds(500), DnsCryptCertificates.Select(ProviderKey, [classic, pq, wrong], Now).ValidUntil);
        Assert.Equal(Now.AddSeconds(40), DnsCryptCertificates.Select(ProviderKey, [classic, pq, future, wrong], Now).ValidUntil);
        Assert.Equal(PostQuantumState.OffersButNotSelected, DnsCryptCertificates.Select(ProviderKey, [classic, pq, future], Now.AddSeconds(40)).State);
    }
}
