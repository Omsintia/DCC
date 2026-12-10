using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Service.PostQuantum;

internal sealed class DnsCryptCertificateProbe
{
    private readonly Func<IPEndPoint, CancellationToken, ValueTask<Stream>> _connect;
    private readonly TimeProvider _time;
    private readonly TimeSpan _timeout;

    internal DnsCryptCertificateProbe() : this(ConnectAsync, TimeProvider.System, TimeSpan.FromSeconds(3)) { }

    internal DnsCryptCertificateProbe(Func<IPEndPoint, CancellationToken, ValueTask<Stream>> connect, TimeProvider time, TimeSpan timeout)
    {
        _connect = connect;
        _time = time;
        _timeout = timeout;
    }

    internal async Task<CertificateProbeResult> CheckAsync(ServerStamp stamp, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (stamp.Protocol != StampProtocol.DnsCrypt) return new(PostQuantumState.NotApplicable);
        if (stamp.PublicKey is not { Length: 32 } key || stamp.Port is < 1 or > 65535 ||
            !IPAddress.TryParse(stamp.AddressIp, out var address) || address.ToString() != stamp.AddressIp ||
            stamp.AddressIp.Contains('%')) return new(PostQuantumState.Unreachable);
        var query = ProviderTxtMessage.Question(stamp.ProviderName, (ushort)RandomNumberGenerator.GetInt32(65_536));
        if (query is null) return new(PostQuantumState.Unreachable);
        var signingKey = key.ToArray();
        if (!DnsCryptCertificates.IsSigningKey(signingKey)) return new(PostQuantumState.Unreachable);
        var endpoint = new IPEndPoint(address, stamp.Port);
        using var deadline = new CancellationTokenSource(_timeout, _time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
        var token = linked.Token;
        try
        {
            // Start the direct numeric connect before the first suspension. The policy caller
            // has just checked this stamp, route and port. No retries, redirects or DNS bootstrap.
            using var stream = await _connect(endpoint, token).ConfigureAwait(false);
            var frame = new byte[2 + query.Length];
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)query.Length);
            query.CopyTo(frame, 2);
            await stream.WriteAsync(frame, token).ConfigureAwait(false);
            var lengthHeader = new byte[2];
            await stream.ReadExactlyAsync(lengthHeader, token).ConfigureAwait(false);
            int size = BinaryPrimitives.ReadUInt16BigEndian(lengthHeader);
            if (size is < ProviderTxtMessage.MinFrameBytes or > ProviderTxtMessage.MaxFrameBytes) return new(PostQuantumState.Unreachable);
            var body = new byte[size];
            await stream.ReadExactlyAsync(body, token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            return ProviderTxtMessage.TryReadCertificates(query, body, out var records)
                ? DnsCryptCertificates.Select(signingKey, records, _time.GetUtcNow(), token)
                : new(PostQuantumState.Unreachable);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(PostQuantumState.Unreachable);
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException)
        {
            ct.ThrowIfCancellationRequested();
            return new(PostQuantumState.Unreachable);
        }
    }

    private static async ValueTask<Stream> ConnectAsync(IPEndPoint endpoint, CancellationToken token)
    {
        // This fixed-purpose TCP client sends only the certificate question above to the
        // pre-authorized numeric stamp. Neither a hostname nor an arbitrary request is accepted.
#pragma warning disable RS0030
        var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(endpoint, token).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
#pragma warning restore RS0030
    }
}
