using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Stamps;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;
using Tomlyn;
using Tomlyn.Model;

namespace DnsCryptControl.Service.Windows;

/// <summary>Runs a short, isolated test of approved relay routes in the verified installed engine.
/// The request supplies a preset choice only. It cannot supply network destinations, a process,
/// a path, or a DNS name. The live config and Windows DNS bindings are never written here.</summary>
[SupportedOSPlatform("windows")]
internal sealed class EasyCryptRouteProbe(ProtectedPaths paths, BinaryIntegrityGate integrity, Func<PlatformResult> seedCatalogs)
{
    private const string Quad9 = "quad9-dnscrypt-ip4-filter-pri";
    private const string Alias = "easy-crypt-1-probe";
    private const string TestName = "example.com";
    internal const string CapableTag = "2.1.21-easy-crypt.1";

    // Both names in each row are resolved in signature-verified lists. Rows pair separate
    // operators: Quad9, DNSCry.pt, Scaleway and CryptoStorm. Endpoint identities must also
    // agree with the reviewed catalog snapshot embedded in this release.
    private static readonly (string Resolver, string Relay)[] Candidates =
    [
        (Quad9, "dnscry.pt-anon-coventry-ipv4"),
        (Quad9, "anon-cs-de"),
        (Quad9, "anon-cs-fl"),
        (Quad9, "anon-scaleway-ams"),
        ("dnscry.pt-amsterdam-ipv4", "anon-scaleway-ams"),
        ("scaleway-fr", "dnscry.pt-anon-coventry-ipv4"),
        ("scaleway-ams", "anon-cs-fr"),
        ("dnscry.pt-amsterdam-ipv4", "anon-cs-de"),
        ("scaleway-fr", "anon-cs-fl"),
        ("dnscry.pt-amsterdam-ipv4", "anon-cs-fl"),
    ];

    internal Result<EasyCryptProbeResponse> Probe(EasyCryptProbePayload request)
    {
        try
        {
            ManagedFilePermissions.VerifyTrustedDirectory(paths.BaseDir);
            ManagedFilePermissions.VerifyTrustedDirectory(paths.StateDir);
            using var executable = File.OpenRead(paths.ProxyExeFile);
            var verified = integrity.Verify(out var engine);
            if (!verified.Success || engine?.Tag != CapableTag)
                return Failure("The installed proxy does not support verified Easy Crypt relay tests.");

            var config = ReadBounded(paths.ConfigFile, 1024 * 1024);
            var hash = Convert.ToHexString(SHA256.HashData(config)).ToLowerInvariant();
            var doc = TomlConfigDocument.Parse(Encoding.UTF8.GetString(config).TrimStart('\ufeff'));
            if (doc.HasErrors || doc.TryGetBool("offline_mode", out var offline) && offline)
                return Failure("Repair the active configuration or turn off offline mode before testing relay routes.");
            if (doc.GetRaw("proxy") is string { Length: > 0 } || doc.GetRaw("http_proxy") is string { Length: > 0 })
                return Failure("Easy Crypt relay tests cannot use the configured proxy. Keep using your manual DNS settings.");
            var seeded = seedCatalogs();
            if (!seeded.Success)
                return Failure(seeded.Message ?? "Could not prepare the signed resolver and relay catalogs.");
            var resolvers = ReadList("public-resolvers.md");
            if (request.Preset == EasyCryptPreset.Oblivious)
                return ProbeOdoh(resolvers, hash);
            var relays = ReadList("relays.md");
            var pairs = Select(doc, request, resolvers, relays);
            if (pairs.Count == 0) return Failure("No approved resolver and relay pair matches your settings.");
            var firstTcp = doc.TryGetBool("force_tcp", out var forceTcp) && forceTcp;
            bool allowClassic = request.Preset == EasyCryptPreset.Anonymized || request.AllowClassic;
            using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(19));
            bool postQuantum = request.Preset == EasyCryptPreset.AnonymizedPostQuantum;
            var result = RankAsync(pairs, firstTcp, allowClassic, postQuantum, budget.Token).GetAwaiter().GetResult();
            return result is { } ranked
                ? Result<EasyCryptProbeResponse>.Ok(new(hash, ranked.Pairs, ranked.ForceTcp))
                : Failure("No tested relay route met the selected policy in time. The previous DNS profile is still active.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or
                                   InvalidOperationException or SocketException or OperationCanceledException or ArgumentException)
        {
            return Failure("Easy Crypt could not complete its isolated relay check.");
        }
    }

    private static Result<EasyCryptProbeResponse> Failure(string message) =>
        Result<EasyCryptProbeResponse>.Fail(IpcErrorCode.OperationFailed, message);

    private Result<EasyCryptProbeResponse> ProbeOdoh(IReadOnlyList<ResolverListEntry> resolvers, string hash)
    {
        var anchor = Reviewed(resolvers, ReadBundledList("public-resolvers.md"), Quad9, StampProtocol.DnsCrypt).FirstOrDefault();
        var target = Reviewed(ReadList("odoh-servers.md"), ReadBundledList("odoh-servers.md"),
            "odoh-cloudflare", StampProtocol.ODoHTarget).FirstOrDefault();
        var relay = Reviewed(ReadList("odoh-relays.md"), ReadBundledList("odoh-relays.md"),
            "odohrelay-crypto-sx", StampProtocol.ODoHRelay).FirstOrDefault();
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        if (anchor is null || target is null || relay is null ||
            !EasyCryptOdohProbe.Check(paths, anchor.Wire, target.Wire, relay.Wire, budget.Token))
            return Failure("The guide's Oblivious DoH route could not be verified. No DNS settings were applied.");
        return Result<EasyCryptProbeResponse>.Ok(new(hash, [], false));
    }

    private IReadOnlyList<ResolverListEntry> ReadList(string name)
    {
        var path = Path.Combine(paths.BaseDir, name);
        var bytes = ReadBounded(path, ResolverListParser.MaxFileChars);
        var signature = Encoding.UTF8.GetString(ReadBounded(path + ".minisig", 16 * 1024));
        return ParseSignedList(bytes, signature, name);
    }

    private static IReadOnlyList<ResolverListEntry> ReadBundledList(string name)
    {
        var assembly = typeof(EasyCryptRouteProbe).Assembly;
        using var list = assembly.GetManifestResourceStream(name)
            ?? throw new InvalidDataException("A reviewed Easy Crypt catalog is missing.");
        using var signature = assembly.GetManifestResourceStream(name + ".minisig")
            ?? throw new InvalidDataException("A reviewed Easy Crypt signature is missing.");
        using var bytes = new MemoryStream();
        list.CopyTo(bytes);
        using var reader = new StreamReader(signature);
        return ParseSignedList(bytes.ToArray(), reader.ReadToEnd(), name);
    }

    private static IReadOnlyList<ResolverListEntry> ParseSignedList(byte[] bytes, string signature, string name)
    {
        if (!ResolverListSignature.VerifiesWithPinnedKey(bytes, signature, name))
            throw new InvalidDataException("A resolver catalog signature could not be verified.");
        var parsed = ResolverListParser.Parse(Encoding.UTF8.GetString(bytes), "");
        if (parsed.WholeFileInvalid || parsed.Truncated || parsed.ProxyWouldStopAtEntryIndex.HasValue)
            throw new InvalidDataException("An Easy Crypt catalog is incomplete.");
        return parsed.Entries;
    }

    private static byte[] ReadBounded(string path, int maximum)
    {
        ManagedTransactionStorage.CheckPath(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        WindowsFileIdentity.VerifyLocalFile(file.SafeFileHandle, path);
        if (file.Length is <= 0 || file.Length > maximum) throw new InvalidDataException("Invalid Easy Crypt input length.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        return data;
    }

    private static List<EasyCryptPair> Select(TomlConfigDocument doc, EasyCryptProbePayload request,
        IReadOnlyList<ResolverListEntry> resolvers, IReadOnlyList<ResolverListEntry> relays)
    {
        bool anon = request.Preset == EasyCryptPreset.Anonymized;
        var policy = ServerSelectionConfig.FromDocument(doc);
        var reviewedResolvers = ReadBundledList("public-resolvers.md");
        var reviewedRelays = ReadBundledList("relays.md");
        var selected = new List<EasyCryptPair>();
        foreach (var (resolverName, relayName) in Candidates)
        {
            if ((resolverName == Quad9) != anon || policy.DisabledServerNames.Contains(resolverName, StringComparer.OrdinalIgnoreCase) ||
                policy.DisabledServerNames.Contains(relayName, StringComparer.OrdinalIgnoreCase))
                continue;
            var relay = Reviewed(relays, reviewedRelays, relayName, StampProtocol.DnsCryptRelay)
                .FirstOrDefault(endpoint => MatchFamily(endpoint.Stamp, policy) && endpoint.Stamp.Port is not (53 or 853));
            if (relay is null) continue;
            var resolver = Reviewed(resolvers, reviewedResolvers, resolverName, StampProtocol.DnsCrypt)
                .FirstOrDefault(endpoint => MatchFamily(endpoint.Stamp, policy) &&
                    endpoint.Stamp.AddressIp != relay.Stamp.AddressIp && (anon ||
                        ((!Enabled(doc, "require_dnssec") || endpoint.Stamp.Dnssec) &&
                         (!Enabled(doc, "require_nolog") || endpoint.Stamp.NoLog) &&
                         (!Enabled(doc, "require_nofilter") || endpoint.Stamp.NoFilter))));
            if (resolver is not null) selected.Add(new(resolverName, resolver.Wire, relay.Wire));
        }
        return selected;
    }

    private static bool Enabled(TomlConfigDocument doc, string key) => doc.TryGetBool(key, out var value) && value;

    private static bool MatchFamily(ServerStamp stamp, ServerSelectionConfig policy) =>
        IPAddress.TryParse(stamp.AddressIp, out var address) &&
        PostQuantum.PostQuantumProbePolicy.IsPublicAddress(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address) &&
        (address.AddressFamily == AddressFamily.InterNetwork || address.IsIPv4MappedToIPv6 ? policy.Ipv4Servers : policy.Ipv6Servers);

    private sealed record CatalogStamp(string Wire, ServerStamp Stamp);

    private static IEnumerable<CatalogStamp> Reviewed(IReadOnlyList<ResolverListEntry> entries,
        IReadOnlyList<ResolverListEntry> snapshot, string name, StampProtocol protocol)
    {
        var found = entries.Where(entry => string.Equals(entry.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
        var seed = snapshot.Where(entry => string.Equals(entry.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (found is not [{ IsSelectable: true, AfterSourceError: false } current] ||
            seed is not [{ IsSelectable: true, AfterSourceError: false } reviewed] ||
            current.StampErrors.Count != 0 || current.Stamps.Count != current.StampStrings.Count)
            yield break;
        for (int i = 0; i < current.Stamps.Count; i++)
        {
            var wire = current.StampStrings[i];
            var stamp = current.Stamps[i];
            if (stamp.Protocol == protocol && reviewed.StampStrings.Contains(wire, StringComparer.Ordinal))
                yield return new(wire, stamp);
        }
    }

    private async Task<(EasyCryptPair[] Pairs, bool ForceTcp)?> RankAsync(IReadOnlyList<EasyCryptPair> candidates,
        bool currentTcp, bool allowClassic, bool postQuantum, CancellationToken ct)
    {
        var first = await MeasureWaveAsync(candidates, currentTcp, allowClassic, ct).ConfigureAwait(false);
        var second = first.Count == 0 || (postQuantum && first.All(x => !x.XWing))
            ? await MeasureWaveAsync(candidates, !currentTcp, allowClassic, ct).ConfigureAwait(false) : [];
        var order = first.Concat(second).OrderByDescending(x => x.XWing).ThenBy(x => x.MedianMs).ToArray();
        if (order.Length == 0) return null;
        var tcp = order[0].ForceTcp;
        return (order.Where(x => x.ForceTcp == tcp).Select(x => x.Pair).Take(postQuantum ? 3 : 1).ToArray(), tcp);
    }

    private sealed record Measurement(EasyCryptPair Pair, bool ForceTcp, bool XWing, int MedianMs);

    private async Task<IReadOnlyList<Measurement>> MeasureWaveAsync(IReadOnlyList<EasyCryptPair> candidates,
        bool forceTcp, bool allowClassic, CancellationToken ct)
    {
        using var slots = new SemaphoreSlim(2);
        var jobs = candidates.Select(async pair =>
        {
            try
            {
                await slots.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    return await MeasureAsync(pair, forceTcp, allowClassic, ct).ConfigureAwait(false);
                }
                finally { slots.Release(); }
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or
                                       InvalidOperationException or Win32Exception or SocketException)
            {
                return null;
            }
        }).ToArray();
        return (await Task.WhenAll(jobs).ConfigureAwait(false)).OfType<Measurement>().ToArray();
    }

    private async Task<Measurement?> MeasureAsync(EasyCryptPair pair, bool forceTcp, bool allowClassic, CancellationToken outer)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(outer);
        budget.CancelAfter(TimeSpan.FromMilliseconds(3200));
        var ct = budget.Token;
        var directory = Directory.CreateDirectory(Path.Combine(paths.StateDir, $"easy-crypt-test-{Guid.NewGuid():N}"));
        try
        {
            var port = PickLoopbackPort();
            var mode = allowClassic ? EasyCryptEngineStatus.Preferred : EasyCryptEngineStatus.Required;
            var config = BuildScratchConfig(pair, port, mode, forceTcp);
            var path = Path.Combine(directory.FullName, "test.toml");
            var bytes = Encoding.UTF8.GetBytes(config);
            File.WriteAllBytes(path, bytes);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var command = new ProcessStartInfo(paths.ProxyExeFile)
            {
                WorkingDirectory = directory.FullName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            command.ArgumentList.Add("-config");
            command.ArgumentList.Add(path);
            using var process = Process.Start(command);
            if (process is null) return null;
            var stdout = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, ct);
            var stderr = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
            try
            {
                var started = new DateTimeOffset(process.StartTime.ToUniversalTime());
                EasyCryptEngineStatus? status;
                do
                {
                    if (process.HasExited) return null;
                    status = EasyCryptEngineStatus.Read(directory.FullName, process.Id, hash, mode, started);
                    if (status?.State is "xwing" or "classic") break;
                    await Task.Delay(80, ct).ConfigureAwait(false);
                } while (true);

                var times = new int[3];
                for (int i = 0; i < times.Length; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    var observation = LoopbackResolveProbe.Probe(IPAddress.Loopback, port, TestName,
                        TimeSpan.FromMilliseconds(450), requirePositiveAnswer: true);
                    if (!observation.ProxyAnswered || process.HasExited) return null;
                    times[i] = observation.ElapsedMs;
                    if (EasyCryptEngineStatus.Read(directory.FullName, process.Id, hash, mode, started)?.State != status.State)
                        return null;
                }
                Array.Sort(times);
                return new(pair, forceTcp, status.State == "xwing", times[1]);
            }
            finally
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                try { await process.WaitForExitAsync(stop.Token).ConfigureAwait(false); }
                finally
                {
                    await budget.CancelAsync().ConfigureAwait(false);
                    try { await Task.WhenAll(stdout, stderr).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                }
            }
        }
        finally
        {
            // This random directory is created under the ACL-checked helper state root. Remove
            // only the files produced by this probe and leave unrelated files alone.
            foreach (var file in directory.EnumerateFiles())
                file.Delete();
            directory.Delete();
        }
    }

    private static int PickLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    internal static string BuildScratchConfig(EasyCryptPair pair, int port, string mode, bool forceTcp) =>
        TomlSerializer.Serialize(new TomlTable
        {
            ["easy_crypt_mode"] = mode,
            ["server_names"] = new TomlArray { Alias },
            ["listen_addresses"] = new TomlArray { FormattableString.Invariant($"127.0.0.1:{port}") },
            ["ipv4_servers"] = true,
            ["ipv6_servers"] = true,
            ["dnscrypt_servers"] = true,
            ["doh_servers"] = false,
            ["odoh_servers"] = false,
            ["pqdnscrypt"] = true,
            ["force_tcp"] = forceTcp,
            ["cache"] = false,
            ["ignore_system_dns"] = true,
            ["netprobe_timeout"] = 0L,
            ["timeout"] = 1250L,
            ["enable_hot_reload"] = false,
            ["bootstrap_resolvers"] = new TomlArray { "127.0.0.1:9" },
            ["static"] = new TomlTable { [Alias] = new TomlTable { ["stamp"] = pair.ResolverStamp } },
            ["anonymized_dns"] = new TomlTable
            {
                ["skip_incompatible"] = true,
                ["direct_cert_fallback"] = false,
                ["routes"] = new TomlArray { new TomlTable { ["server_name"] = Alias, ["via"] = new TomlArray { pair.RelayStamp } } },
            },
        });
}
