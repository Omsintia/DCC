using System.Buffers.Binary;
using System.Net;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.PostQuantum;

namespace DnsCryptControl.Service.Tests;

public class DnsCryptCertificateProbeTests
{
    private const string Provider = "2.dnscrypt-cert.resolver.test";
    private static readonly byte[] ProviderWire = [1, (byte)'2', 13, .. "dnscrypt-cert"u8, 8, .. "resolver"u8, 4, .. "test"u8, 0];
    private static ServerStamp Stamp() => new(StampProtocol.DnsCrypt, 0, "192.0.2.9", 8443,
        DnsCryptCertificateTests.ProviderKey, Provider, [], null, null, [], false);
    private sealed class Clock : TimeProvider { public override DateTimeOffset GetUtcNow() => DnsCryptCertificateTests.Now; }

    internal static byte[] Framed(byte[] body)
    {
        var frame = new byte[body.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)body.Length);
        body.CopyTo(frame, 2);
        return frame;
    }

    private static byte[] TxtData(byte[] certificate) => certificate.Chunk(180)
        .SelectMany(chunk => new byte[] { (byte)chunk.Length }.Concat(chunk)).ToArray();

    private static byte[] Record(byte[] owner, ushort type, byte[] rdata, ushort cls = 1)
    {
        var header = new byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(header, type);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2), cls);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(8), (ushort)rdata.Length);
        return [.. owner, .. header, .. rdata];
    }

    private static byte[] Reply(byte[] request, params byte[][] answers)
    {
        var query = request[2..];
        query[2] = 0x81;
        query[3] = 0x80;
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(6), (ushort)answers.Length);
        return [.. query, .. answers.SelectMany(a => a)];
    }

    private sealed class Exchange(Func<byte[], byte[]> respond) : Stream
    {
        internal byte[]? Query { get; private set; }
        internal bool Closed { get; private set; }
        private MemoryStream? _response;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            Assert.Null(Query);
            Query = buffer.ToArray();
            _response = new MemoryStream(respond(Query));
            return ValueTask.CompletedTask;
        }
        // Deliberately split the length header and RR data over multiple TCP reads.
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) =>
            _response!.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], ct);
        protected override void Dispose(bool disposing) { Closed = true; _response?.Dispose(); base.Dispose(disposing); }
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static DnsCryptCertificateProbe Probe(Exchange exchange) => new((endpoint, _) =>
    {
        Assert.Equal(new IPEndPoint(IPAddress.Parse("192.0.2.9"), 8443), endpoint);
        return ValueTask.FromResult<Stream>(exchange);
    }, new Clock(), TimeSpan.FromSeconds(5));

    [Fact]
    public async Task Only_provider_TXT_is_sent_and_compressed_multisegment_response_is_authenticated()
    {
        byte[] certificate = DnsCryptCertificateTests.Signed(3, 42);
        var exchange = new Exchange(q => Framed(Reply(q, Record([0xc0, 12], 16, TxtData(certificate)))));
        var result = await Probe(exchange).CheckAsync(Stamp(), CancellationToken.None);
        Assert.Equal(PostQuantumState.UsesPostQuantum, result.State);
        var query = Assert.IsType<byte[]>(exchange.Query);
        Assert.Equal(query.Length - 2, BinaryPrimitives.ReadUInt16BigEndian(query));
        Assert.Equal(new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, query[4..14]);
        byte[] question = [.. ProviderWire, 0, 16, 0, 1];
        Assert.Equal(question, query[14..]);
        Assert.True(exchange.Closed);
    }

    [Fact]
    public async Task In_answer_aliases_are_followed_only_inside_the_authenticated_provider_question()
    {
        byte[] alias = [4, .. "cert"u8, 0xc0, 12];
        var txt = TxtData(DnsCryptCertificateTests.Signed(2, 7));
        var exchange = new Exchange(q =>
        {
            // A DNS responder may vary the case of the echoed question.
            var answer = Reply(q, Record([0xc0, 12], 5, alias), Record(alias, 16, txt));
            answer[15] = (byte)'D';
            return Framed(answer);
        });
        Assert.Equal(PostQuantumState.ClassicOnly, (await Probe(exchange).CheckAsync(Stamp(), default)).State);
    }

    [Fact]
    public async Task Excess_certificates_or_CNAME_cycles_cannot_produce_a_partial_selection()
    {
        var txt = Record([0xc0, 12], 16, TxtData(DnsCryptCertificateTests.Signed(1, 8)));
        var shortTxt = Record([0xc0, 12], 16, [1, 42]);
        var tooMany = new Exchange(q => Framed(Reply(q, [txt, .. Enumerable.Repeat(shortTxt, 64)])));
        var loop = new Exchange(q => Framed(Reply(q, Record([0xc0, 12], 5, [0xc0, 12]), txt)));
        foreach (var exchange in new[] { tooMany, loop })
            Assert.Equal(PostQuantumState.Unreachable, (await Probe(exchange).CheckAsync(Stamp(), default)).State);
    }

    [Fact]
    public async Task Text_fragments_from_separate_records_are_never_joined_into_one_certificate()
    {
        var cert = DnsCryptCertificateTests.Signed(3, 9);
        var exchange = new Exchange(q => Framed(Reply(q,
            Record([0xc0, 12], 16, TxtData(cert[..660])),
            Record([0xc0, 12], 16, TxtData(cert[660..])))));
        Assert.Equal(PostQuantumState.Unreachable, (await Probe(exchange).CheckAsync(Stamp(), default)).State);
    }

    [Theory]
    [InlineData(4095, PostQuantumState.UsesPostQuantum)]
    [InlineData(4096, PostQuantumState.Unreachable)]
    public async Task Certificate_frames_obey_the_tagged_engines_TCP_size_limit(int total, PostQuantumState expected)
    {
        // dnsutils._dnsExchange uses common.ReadPrefixed, which rejects lengths above MaxDNSPacketSize-1.
        var answer = Record([0xc0, 12], 16, TxtData(DnsCryptCertificateTests.Signed(3, 9)));
        var exchange = new Exchange(q =>
        {
            int withoutPadding = Reply(q, answer, Record([0xc0, 12], 65000, [])).Length;
            return Framed(Reply(q, answer, Record([0xc0, 12], 65000, new byte[total - withoutPadding])));
        });
        Assert.Equal(expected, (await Probe(exchange).CheckAsync(Stamp(), default)).State);
    }

    [Theory]
    [InlineData("txid")]
    [InlineData("question-owner")]
    [InlineData("question-type")]
    [InlineData("question-class")]
    [InlineData("not-response")]
    [InlineData("opcode")]
    [InlineData("truncated")]
    [InlineData("rcode")]
    [InlineData("wrong-answer-owner")]
    [InlineData("wrong-answer-class")]
    [InlineData("compression-loop")]
    [InlineData("malformed-txt")]
    [InlineData("authority-only")]
    [InlineData("trailing-bytes")]
    [InlineData("early-eof")]
    public async Task Incomplete_or_unrelated_responses_never_become_capability_evidence(string defect)
    {
        var txt = TxtData(DnsCryptCertificateTests.Signed(3, 3));
        var exchange = new Exchange(q =>
        {
            byte[] owner = defect == "wrong-answer-owner" ? [1, (byte)'x', 0] : [0xc0, 12];
            if (defect == "compression-loop") owner = [0xc0, (byte)(q.Length - 2)];
            var body = Reply(q, Record(owner, 16, defect == "malformed-txt" ? [180, 1] : txt,
                defect == "wrong-answer-class" ? (ushort)2 : (ushort)1));
            switch (defect)
            {
                case "txid": body[0] ^= 1; break;
                case "question-owner": body[13]++; break;
                case "question-type": body[q.Length - 5] = 1; break;
                case "question-class": body[q.Length - 3] = 2; break;
                case "not-response": body[2] &= 0x7f; break;
                case "opcode": body[2] |= 8; break;
                case "truncated": body[2] |= 2; break;
                case "rcode": body[3] |= 3; break;
                case "authority-only": body[7] = 0; body[9] = 1; break;
                case "trailing-bytes": body = [.. body, 42]; break;
                case "early-eof": return Framed(body)[..^1];
            }
            return Framed(body);
        });
        Assert.Equal(PostQuantumState.Unreachable, (await Probe(exchange).CheckAsync(Stamp(), CancellationToken.None)).State);
        Assert.True(exchange.Closed);
    }

    [Fact]
    public async Task Cancel_before_connect_does_no_work_and_timeout_is_distinct_from_caller_cancellation()
    {
        int attempts = 0;
        var began = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = new DnsCryptCertificateProbe(async (_, token) =>
        {
            attempts++;
            began.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
            throw new InvalidOperationException();
        }, new Clock(), TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe.CheckAsync(Stamp(), new CancellationToken(true)));
        Assert.Equal(0, attempts);
        using var cancel = new CancellationTokenSource();
        var checking = probe.CheckAsync(Stamp(), cancel.Token);
        await began.Task.WaitAsync(TimeSpan.FromSeconds(1));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => checking);
        Assert.Equal(PostQuantumState.Unreachable, (await probe.CheckAsync(Stamp(), CancellationToken.None)).State);
    }

    [Fact]
    public async Task Malformed_or_non_dnscrypt_stamps_never_connect()
    {
        var probe = new DnsCryptCertificateProbe((_, _) => throw new InvalidOperationException("unexpected network"),
            new Clock(), TimeSpan.FromSeconds(1));
        Assert.Equal(PostQuantumState.NotApplicable, (await probe.CheckAsync(Stamp() with { Protocol = StampProtocol.DoH }, default)).State);
        foreach (var malformed in new[] { Stamp() with { AddressIp = "resolver.test" }, Stamp() with { ProviderName = "a..b" },
                     Stamp() with { ProviderName = "bad\nname" }, Stamp() with { Port = 0 }, Stamp() with { PublicKey = [] },
                     Stamp() with { PublicKey = new byte[32] } })
            Assert.Equal(PostQuantumState.Unreachable, (await probe.CheckAsync(malformed, default)).State);
    }

    private sealed class PendingRead : MemoryStream
    {
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return 0;
        }
    }

    [Fact]
    public async Task Cancellation_during_the_response_disposes_the_connection()
    {
        var stream = new PendingRead();
        var probe = new DnsCryptCertificateProbe((_, _) => ValueTask.FromResult<Stream>(stream),
            new Clock(), TimeSpan.FromSeconds(5));
        using var cancel = new CancellationTokenSource();
        var pending = probe.CheckAsync(Stamp(), cancel.Token);
        await stream.Started.Task.WaitAsync(TimeSpan.FromSeconds(1));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.False(stream.CanRead);
    }
}
