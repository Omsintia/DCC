using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using DnsCryptControl.Core.Toml;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace DnsCryptControl.Service.Windows;

internal enum ProxyReadinessState { Ready, Stopped, Unknown }

/// <summary>dnscrypt-proxy binds listeners before initializing plugins. Its TCP accept loop starts
/// afterwards. An empty connection closed by that loop checks application readiness without sending a
/// DNS query. Local CIM identifies the service process and the owner of the listening and connected sockets.</summary>
internal sealed class ProxyApplyReadiness(ProtectedPaths paths)
{
    private sealed record Generation(int Pid, long StartedUtcTicks);

    public ProxyReadinessState Check(string tomlText)
    {
        var endpoints = LocalListeners(tomlText);
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        try
        {
            using var session = CimSession.Create(null); // local machine, no remote session argument
            using var options = new CimOperationOptions { Timeout = TimeSpan.FromSeconds(2), CancellationToken = budget.Token };
            while (!budget.IsCancellationRequested)
            {
                var generation = ReadService(session, options, out var stopped);
                if (stopped) return ProxyReadinessState.Stopped;
                if (endpoints.Count == 0) return ProxyReadinessState.Unknown;
                if (generation is not null)
                {
                    foreach (var endpoint in endpoints)
                    {
                        budget.Token.ThrowIfCancellationRequested();
                        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
                        attempt.CancelAfter(TimeSpan.FromMilliseconds(900));
                        try
                        {
                            if (ConfirmListener(endpoint, port => OwnsSocket(session, options, generation.Pid, endpoint, port),
                                () => ReadService(session, options, out _) == generation, AcceptedLocally, attempt.Token))
                                return ProxyReadinessState.Ready;
                        }
                        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException)
                        { continue; }
                    }
                }
                budget.Token.WaitHandle.WaitOne(150);
            }
        }
        catch (Exception ex) when (ex is CimException or Win32Exception or IOException or UnauthorizedAccessException
                                   or OperationCanceledException or InvalidOperationException or TimeoutException
                                   or ArgumentException or NotSupportedException)
        { /* An unavailable identity or listener leaves the operation pending. */ }
        return ProxyReadinessState.Unknown;
    }

    internal static IReadOnlyList<IPEndPoint> LocalListeners(string toml)
    {
        var doc = TomlConfigDocument.Parse(toml);
        if (doc.HasErrors) return [];
        IEnumerable<string> configured = doc.GetRaw("listen_addresses") is null ? ["127.0.0.1:53"]
            : doc.TryGetStringArray("listen_addresses", out var dns) ? dns : [];
        if (doc.TryGetStringArray("local_doh.listen_addresses", out var doh)) configured = configured.Concat(doh);
        var result = new List<IPEndPoint>();
        foreach (var value in configured)
        {
            if (!IPEndPoint.TryParse(value, out var ep) || ep.Port == 0) continue;
            if (ep.Address.Equals(IPAddress.Any)) ep = new IPEndPoint(IPAddress.Loopback, ep.Port);
            if (ep.Address.Equals(IPAddress.IPv6Any)) ep = new IPEndPoint(IPAddress.IPv6Loopback, ep.Port);
            if (IPAddress.IsLoopback(ep.Address) && !result.Contains(ep)) result.Add(ep);
            if (result.Count == 16) break;
        }
        return result;
    }

    private Generation? ReadService(CimSession session, CimOperationOptions options, out bool stopped)
    {
        stopped = false;
        const string query = "SELECT ProcessId,State FROM Win32_Service WHERE Name='dnscrypt-proxy'";
        foreach (var row in session.QueryInstances(@"root\cimv2", "WQL", query, options))
        {
            using (row)
            {
                var state = row.CimInstanceProperties["State"]?.Value as string;
                stopped = state == "Stopped";
                if (state != "Running" || row.CimInstanceProperties["ProcessId"]?.Value is not uint pid || pid > int.MaxValue)
                    return null;
                using var process = Process.GetProcessById((int)pid);
                if (!string.Equals(process.MainModule?.FileName, paths.ProxyExeFile, StringComparison.OrdinalIgnoreCase))
                    return null;
                return new Generation(process.Id, process.StartTime.ToUniversalTime().Ticks);
            }
        }
        return null;
    }

    private static bool OwnsSocket(CimSession session, CimOperationOptions options, int pid, IPEndPoint endpoint, int? peerPort)
    {
        // All query values come from OS integers. 2=Listen, 5=Established in MSFT_NetTCPConnection.
        var query = FormattableString.Invariant($"SELECT LocalAddress FROM MSFT_NetTCPConnection WHERE OwningProcess={pid} AND LocalPort={endpoint.Port}");
        query += peerPort is { } port ? " AND State=5 AND RemotePort=" + port.ToString(CultureInfo.InvariantCulture) : " AND State=2";
        foreach (var row in session.QueryInstances(@"root\StandardCimv2", "WQL", query, options))
        {
            using (row)
            {
                if (!IPAddress.TryParse(row.CimInstanceProperties["LocalAddress"]?.Value as string, out var bound)) continue;
                if (bound.Equals(endpoint.Address) || (peerPort is null && bound.AddressFamily == endpoint.AddressFamily &&
                    (bound.Equals(IPAddress.Any) || bound.Equals(IPAddress.IPv6Any)))) return true;
            }
        }
        return false;
    }

    private static async Task<bool> AcceptedLocally(IPEndPoint endpoint, Func<int, bool> verifyOwner, CancellationToken ct)
    {
        if (!IPAddress.IsLoopback(endpoint.Address)) return false;
        // Apply readiness only. Numeric loopback, kernel-confirmed owner, zero bytes sent.
#pragma warning disable RS0030
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(endpoint, ct).ConfigureAwait(false);
        if (socket.LocalEndPoint is not IPEndPoint local || !verifyOwner(local.Port)) return false;
        socket.Shutdown(SocketShutdown.Send);
        return await socket.ReceiveAsync(new byte[1].AsMemory(), SocketFlags.None, ct).ConfigureAwait(false) == 0;
#pragma warning restore RS0030
    }

    internal static bool ConfirmListener(IPEndPoint endpoint, Func<int?, bool> ownsSocket, Func<bool> sameGeneration,
        Func<IPEndPoint, Func<int, bool>, CancellationToken, Task<bool>> accept, CancellationToken ct)
    {
        return IPAddress.IsLoopback(endpoint.Address) && ownsSocket(null) &&
            accept(endpoint, port => ownsSocket(port), ct).GetAwaiter().GetResult() &&
            sameGeneration() && ownsSocket(null);
    }
}
