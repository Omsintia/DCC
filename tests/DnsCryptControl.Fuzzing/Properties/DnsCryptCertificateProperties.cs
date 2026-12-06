using CsCheck;
using DnsCryptControl.FuzzTargets;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.PostQuantum;

namespace DnsCryptControl.Fuzzing.Properties;

public class DnsCryptCertificateProperties
{
    [Fact]
    [Trait("Category", "Fuzz")]
    public void Certificate_and_response_decoders_are_total_on_arbitrary_bytes() =>
        Gen.Byte.Array.Sample(data => FuzzDecoders.Invoke("dnscrypt-cert", data), iter: Fuzz.Iter);

    [Theory]
    [InlineData("classic.signed", PostQuantumState.ClassicOnly)]
    [InlineData("pq.signed", PostQuantumState.UsesPostQuantum)]
    [InlineData("rollover.dns", PostQuantumState.OffersButNotSelected)]
    public void Independent_offline_signatures_decode_to_expected_state(string fixture, PostQuantumState expected)
    {
        // Fixed binary fixtures signed independently of BouncyCastle with Python cryptography's
        // Ed25519 signer and the public RFC 8032 vector 1 test seed.
        var data = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Corpus", "dnscrypt-cert", "seeds", fixture));
        byte[] key = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        List<byte[]> records = [data];
        if (fixture.EndsWith(".dns", StringComparison.Ordinal))
            Assert.True(ProviderTxtMessage.TryReadCertificates(ProviderTxtMessage.Question("2.dnscrypt-cert.resolver.test", 0x4321)!, data, out records));
        var now = DateTimeOffset.FromUnixTimeSeconds(2_000_000_000);
        Assert.Equal(expected, DnsCryptCertificates.Select(key, records, now).State);
        FuzzDecoders.Invoke("dnscrypt-cert", data);
        for (int i = 0; i < data.Length; i += 11)
        {
            var mutant = data.ToArray();
            mutant[i] ^= 0x80;
            FuzzDecoders.Invoke("dnscrypt-cert", mutant);
        }
    }
}
