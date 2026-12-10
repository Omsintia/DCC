using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Service.PostQuantum;
using DnsCryptControl.Service.State;
using Tomlyn;
using Tomlyn.Model;

namespace DnsCryptControl.Service.Windows;

[SupportedOSPlatform("windows")]
internal static class EasyCryptOdohProbe
{
    private const string AnchorAlias = "easy-crypt-odoh-anchor";
    private const string TargetAlias = "easy-crypt-odoh-target";
    private const string RelayAlias = "easy-crypt-odoh-relay";
    private const string TestName = "example.com";
    private const string AnchorFile = "anchor.toml";
    private const string TargetFile = "target.toml";

    // The caller supplies stamps from authenticated catalogs and verifies the installed engine.
    // ODoH still makes the protocol's direct HTTPS request for the target's public keys.
    // The target child uses the named relay for DNS, and the separate anchor for name bootstrap.
    internal static bool Check(ProtectedPaths paths, string anchorStamp, string targetStamp, string relayStamp,
        CancellationToken ct)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromMilliseconds(10800));
        string? directory = null;
        bool confirmed = false;
        bool cleaned = true;
        try
        {
            budget.Token.ThrowIfCancellationRequested();
            ManagedFilePermissions.VerifyTrustedDirectory(paths.BaseDir);
            ManagedFilePermissions.VerifyTrustedDirectory(paths.StateDir);
            ManagedTransactionStorage.CheckPath(paths.ProxyExeFile);
            using var executable = File.OpenRead(paths.ProxyExeFile);
            _ = ManagedFilePermissions.ReadTrustedFileAccess(executable, paths.ProxyExeFile);

            var (anchorPort, targetPort) = PickLoopbackPorts();
            var (anchorConfig, targetConfig) = BuildScratchConfigs(anchorStamp, targetStamp, relayStamp, anchorPort, targetPort);
            directory = Path.Combine(paths.StateDir, $"easy-crypt-odoh-{Guid.NewGuid():N}");
            ManagedFilePermissions.EnsurePrivateDirectory(directory);
            string anchorPath = WriteConfig(directory, AnchorFile, anchorConfig);
            string targetPath = WriteConfig(directory, TargetFile, targetConfig);
            budget.Token.ThrowIfCancellationRequested();
            using var anchor = ScratchProxy.Start(paths.ProxyExeFile, anchorPath, anchorPort, isTarget: false);
            using var anchorBudget = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
            anchorBudget.CancelAfter(TimeSpan.FromSeconds(3));
            if (WaitForAnswer(anchor, anchorBudget.Token))
            {
                using var target = ScratchProxy.Start(paths.ProxyExeFile, targetPath, targetPort, isTarget: true);
                confirmed = WaitForAnswer(target, budget.Token) && !anchor.HasExited;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or
            InvalidOperationException or SocketException or OperationCanceledException or ArgumentException)
        {
            confirmed = false;
        }
        finally
        {
            if (directory is not null)
                cleaned = DeleteScratchFiles(directory);
        }
        return confirmed && cleaned && !budget.IsCancellationRequested;
    }

    internal static (string Anchor, string Target) BuildScratchConfigs(string anchorStamp, string targetStamp,
        string relayStamp, int anchorPort, int targetPort)
    {
        if (anchorPort is < 1024 or > 65535 || targetPort is < 1024 or > 65535 || anchorPort == targetPort)
            throw new ArgumentException("The ODoH check requires two distinct unprivileged loopback ports.");
        if (!ServerStampParser.TryParse(anchorStamp, out var anchor, out _) || anchor is not { Protocol: StampProtocol.DnsCrypt } ||
            !IPAddress.TryParse(anchor.AddressIp, out var address) || !PostQuantumProbePolicy.IsPublicAddress(address) ||
            address.AddressFamily != AddressFamily.InterNetwork || anchor.Port is 53 or 853 ||
            !ServerStampParser.TryParse(targetStamp, out var target, out _) || target is not { Protocol: StampProtocol.ODoHTarget } ||
            !ServerStampParser.TryParse(relayStamp, out var relay, out _) || relay is not { Protocol: StampProtocol.ODoHRelay } ||
            string.Equals(relay.Hostname, target.Hostname, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The ODoH check requires a public IPv4 DNSCrypt anchor and a separate ODoH target and relay.");

        var anchorConfig = ResolverConfig(anchorPort, anchorPort, AnchorAlias, anchorStamp, odoh: false);
        var targetConfig = ResolverConfig(targetPort, anchorPort, TargetAlias, targetStamp, odoh: true);
        ((TomlTable)targetConfig["static"]!)[RelayAlias] = new TomlTable { ["stamp"] = relayStamp };
        targetConfig["anonymized_dns"] = new TomlTable
        {
            ["skip_incompatible"] = true,
            ["direct_cert_fallback"] = false,
            ["routes"] = new TomlArray { new TomlTable { ["server_name"] = TargetAlias, ["via"] = new TomlArray { RelayAlias } } },
        };
        return (TomlSerializer.Serialize(anchorConfig), TomlSerializer.Serialize(targetConfig));
    }

    private static TomlTable ResolverConfig(int port, int bootstrapPort, string name, string stamp, bool odoh) => new()
    {
        ["easy_crypt_no_system_dns"] = true,
        ["ignore_system_dns"] = true,
        ["netprobe_timeout"] = 0L,
        ["bootstrap_resolvers"] = new TomlArray { Loopback(bootstrapPort) },
        ["listen_addresses"] = new TomlArray { Loopback(port) },
        ["server_names"] = new TomlArray { name },
        ["ipv4_servers"] = true,
        ["ipv6_servers"] = false,
        ["dnscrypt_servers"] = !odoh,
        ["doh_servers"] = false,
        ["odoh_servers"] = odoh,
        ["force_tcp"] = false,
        ["cache"] = false,
        ["block_undelegated"] = false,
        ["enable_hot_reload"] = false,
        ["log_level"] = 2L,
        ["timeout"] = 1250L,
        ["static"] = new TomlTable { [name] = new TomlTable { ["stamp"] = stamp } },
    };

    internal static bool IsSuccessfulTargetInitialization(string diagnostic)
    {
        var message = NoticeMessage(diagnostic);
        const string prefix = $"[{TargetAlias}] OK (ODoH) - rtt: ";
        return message.StartsWith(prefix, StringComparison.Ordinal) && message.EndsWith("ms", StringComparison.Ordinal) &&
            int.TryParse(message[prefix.Length..^2], NumberStyles.None, CultureInfo.InvariantCulture, out _);
    }

    private static ReadOnlySpan<char> NoticeMessage(string line)
    {
        const int timePrefixLength = 21;
        const string severity = " [NOTICE] ";
        return line.Length > timePrefixLength && line[0] == '[' && line[timePrefixLength - 1] == ']' &&
            line.AsSpan(timePrefixLength).StartsWith(severity, StringComparison.Ordinal)
            ? line.AsSpan(timePrefixLength + severity.Length) : [];
    }

    private static string Loopback(int port) => FormattableString.Invariant($"127.0.0.1:{port}");

    private static (int Anchor, int Target) PickLoopbackPorts()
    {
        using var anchorListener = new TcpListener(IPAddress.Loopback, 0);
        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        anchorListener.Start();
        targetListener.Start();
        return (((IPEndPoint)anchorListener.LocalEndpoint).Port, ((IPEndPoint)targetListener.LocalEndpoint).Port);
    }

    private static string WriteConfig(string directory, string name, string contents)
    {
        string path = Path.Combine(directory, name);
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(stream);
        writer.Write(contents);
        return path;
    }

    private static bool DeleteScratchFiles(string directory)
    {
        try
        {
            ManagedTransactionStorage.CheckPath(directory);
            if (!Directory.Exists(directory)) return true;
            File.Delete(Path.Combine(directory, AnchorFile));
            File.Delete(Path.Combine(directory, TargetFile));
            Directory.Delete(directory);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
    }

    private static bool WaitForAnswer(ScratchProxy proxy, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && !proxy.HasExited)
        {
            if (proxy.Ready)
            {
                var answer = LoopbackResolveProbe.Probe(IPAddress.Loopback, proxy.Port, TestName, TimeSpan.FromMilliseconds(320));
                const string positiveReply = "RCODE=0, ancount=";
                if (answer.ProxyAnswered && answer.Detail is { } detail && detail.StartsWith(positiveReply, StringComparison.Ordinal) &&
                    int.TryParse(detail.AsSpan(positiveReply.Length), CultureInfo.InvariantCulture, out var answers) &&
                    answers > 0 && !proxy.HasExited && !ct.IsCancellationRequested)
                    return true;
            }
            ct.WaitHandle.WaitOne(65);
        }
        return false;
    }

    private sealed class ScratchProxy(Process process, int port, bool isTarget) : IDisposable
    {
        private readonly string _listenerNotice = $"Now listening to {Loopback(port)} [UDP]";
        private volatile bool _listenerConfirmed, _relayConfirmed, _targetConfirmed;
        private bool _started;

        internal int Port => port;
        internal bool HasExited => process.HasExited;
        internal bool Ready => _listenerConfirmed && (!isTarget || (_relayConfirmed && _targetConfirmed));

        internal static ScratchProxy Start(string executable, string config, int port, bool isTarget)
        {
            var command = new ProcessStartInfo(executable)
            {
                WorkingDirectory = Path.GetDirectoryName(config)!,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            command.ArgumentList.Add("-config");
            command.ArgumentList.Add(config);
            var process = new Process { StartInfo = command };
            var proxy = new ScratchProxy(process, port, isTarget);
            try
            {
                process.ErrorDataReceived += proxy.OnDiagnostic;
                if (!process.Start()) throw new InvalidOperationException("Unable to start the isolated DNS proxy.");
                proxy._started = true;
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                return proxy;
            }
            catch
            {
                proxy.Dispose();
                throw;
            }
        }

        private void OnDiagnostic(object sender, DataReceivedEventArgs entry)
        {
            if (entry.Data is not { } line) return;
            var message = NoticeMessage(line);
            if (message.SequenceEqual(_listenerNotice)) _listenerConfirmed = true;
            if (!isTarget) return;
            if (message.SequenceEqual($"Anonymizing queries for [{TargetAlias}] via [{RelayAlias}]")) _relayConfirmed = true;
            if (IsSuccessfulTargetInitialization(line)) _targetConfirmed = true;
        }

        public void Dispose()
        {
            try
            {
                if (!_started || process.HasExited) return;
                try { process.Kill(); }
                catch (InvalidOperationException) when (process.HasExited) { return; }
                if (!process.WaitForExit(300)) throw new IOException("Isolated DNS proxy termination could not be confirmed.");
            }
            finally { process.Dispose(); }
        }
    }
}
