using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Core.Sources;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;
using DnsCryptControl.Service.Windows;
using Tomlyn.Model;

namespace DnsCryptControl.Service.PostQuantum;

internal sealed class PostQuantumCatalog(ProtectedPaths paths, ProtectionStateStore intent, IFirewallRuleStore firewall)
{
    private static readonly string[] KnownFiles = ["public-resolvers.md", "relays.md", "odoh-servers.md", "odoh-relays.md"];
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly ManagedFileTransaction _journal = new(paths);
    private readonly Dictionary<string, (string Hash, string SignatureHash, string Text)> _verified = new(StringComparer.Ordinal);
    private string? _policyIdentity;
    private PostQuantumProbePolicy? _policy;

    public PostQuantumCatalogLease Open()
    {
        // COM and the intent store must distinguish "not armed" from a failed read.
        // The display-oriented IsKillSwitchActive() collapses COM errors to false.
        var live = firewall.ListNamesForEgress();
        bool hasRule = live.Any(name => FirewallKillSwitch.AllRuleNames.Contains(name, StringComparer.OrdinalIgnoreCase));
        var pins = new List<IDisposable>();
        try
        {
            TryPinIntent(pins);
            if (!intent.TryLoad(out var protection)) throw new InvalidDataException("Protection intent is unreadable.");
            var config = Pin(paths.ConfigFile, 8 * 1024 * 1024, pins);
            string configHash = Convert.ToHexString(SHA256.HashData(config));
            var receipt = _journal.LatestResult();
            if (!receipt.Success || receipt.Value is null ||
                receipt.Value.Phase is ManagedTransactionPhase.Applying or ManagedTransactionPhase.Restarting or ManagedTransactionPhase.Restoring ||
                (receipt.Value.OperationId.HasValue && !string.Equals(receipt.Value.ResultBaseSha256, configHash, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("The configuration is awaiting an acknowledged apply.");

            var doc = TomlConfigDocument.Parse(Text(config));
            if (doc.HasErrors) throw new InvalidDataException("Invalid resolver configuration.");
            var sources = ReadSources(doc);
            var lists = new Dictionary<string, string>(StringComparer.Ordinal);
            var fingerprint = new StringBuilder(configHash);
            foreach (string file in sources.Select(s => s.File).Distinct(StringComparer.Ordinal))
            {
                var bytes = Pin(Path.Combine(paths.BaseDir, file), ResolverListParser.MaxFileChars, pins);
                var signature = Pin(Path.Combine(paths.BaseDir, file + ".minisig"), 16 * 1024, pins);
                string hash = Convert.ToHexString(SHA256.HashData(bytes));
                string sigHash = Convert.ToHexString(SHA256.HashData(signature));
                if (!_verified.TryGetValue(file, out var old) || old.Hash != hash || old.SignatureHash != sigHash)
                {
                    if (!ResolverListSignature.VerifiesWithPinnedKey(bytes, Text(signature), file))
                        throw new InvalidDataException("The resolver cache signature could not be verified.");
                    old = (hash, sigHash, Text(bytes));
                    _verified[file] = old;
                }
                lists.Add(file, old.Text);
                fingerprint.Append(hash).Append(sigHash);
            }
            var identity = fingerprint.ToString();
            if (_policy is null || _policyIdentity != identity)
            {
                var entries = new List<ResolverListEntry>();
                foreach (var source in sources)
                {
                    var parsed = ResolverListParser.Parse(lists[source.File], source.Prefix);
                    if (parsed.WholeFileInvalid || parsed.Truncated || parsed.ProxyWouldStopAtEntryIndex.HasValue ||
                        entries.Count + parsed.Entries.Count > 2 * ResolverListParser.MaxEntries)
                        throw new InvalidDataException("A configured resolver cache is incomplete.");
                    entries.AddRange(parsed.Entries);
                }
                _policy = new PostQuantumProbePolicy(doc, entries);
                _policyIdentity = identity;
            }
            return new PostQuantumCatalogLease(_policy, hasRule || protection.KillSwitchEnabled, pins);
        }
        catch
        {
            foreach (var file in pins) file.Dispose();
            throw;
        }
    }

    private List<(string File, string Prefix)> ReadSources(TomlConfigDocument doc)
    {
        var result = new List<(string File, string Prefix)>();
        if (doc.GetRaw("sources") is null) return result;
        if (doc.GetRaw("sources") is not TomlTable sources || sources.Count > 32)
            throw new InvalidDataException("Unsupported resolver sources.");
        foreach (var source in sources.Values)
        {
            if (source is not TomlTable table || !table.TryGetValue("cache_file", out var rawPath) || rawPath is not string configured ||
                !table.TryGetValue("minisign_key", out var rawKey) || rawKey is not string key || key != ResolverListSignature.PinnedResolverListKeyBase64)
                throw new InvalidDataException("An unverified source can change resolver identities.");
            if ((table.TryGetValue("format", out var format) && format is not "v2") ||
                (table.TryGetValue("urls", out var mirrors) && (mirrors is not TomlArray names || names.Any(v => v is not string))) ||
                (table.TryGetValue("url", out var mirror) && mirror is not string))
                throw new InvalidDataException("Unsupported resolver source format or mirror configuration.");
            string? file = KnownFiles.FirstOrDefault(name => SafePath.IsManagedPath(configured, paths.BaseDir, Path.Combine(paths.BaseDir, name)));
            if (file is null) throw new InvalidDataException("The resolver cache is outside the managed catalog.");
            var prefix = table.TryGetValue("prefix", out var setPrefix) ? setPrefix : "";
            if (prefix is not string text || (text.Length != 0 && !ServerNamePolicy.IsAllowedName(text)))
                throw new InvalidDataException("Invalid resolver source prefix.");
            result.Add((file, text));
        }
        return result;
    }

    private void TryPinIntent(List<IDisposable> pins)
    {
        try
        {
            // TryLoad reads this same protected path. Holding it through authorization prevents
            // replacement between the intent read and connect initiation.
            using var json = JsonDocument.Parse(Text(Pin(paths.ProtectionStateFile, 1024 * 1024, pins)));
            if (json.RootElement.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Invalid protection intent.");
            string[] fields = ["protectionEnabled", "killSwitchEnabled", "leakMitigationsEnabled"];
            foreach (string field in fields)
            {
                var values = json.RootElement.EnumerateObject().Where(p => p.NameEquals(field)).ToArray();
                if (values.Length != 1 || values[0].Value.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                    throw new InvalidDataException("Incomplete protection intent.");
            }
        }
        catch (JsonException ex) { throw new InvalidDataException("Invalid protection intent.", ex); }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
    }

    private static string Text(byte[] bytes) =>
        StrictUtf8.GetString(bytes.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? bytes.AsSpan(Encoding.UTF8.Preamble.Length) : bytes);

    private static byte[] Pin(string path, int limit, List<IDisposable> pins)
    {
        ManagedTransactionStorage.CheckPath(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        pins.Add(file);
        // Verify the opened handle as well as checking ancestors. The handle denies write/delete
        // sharing until this wave has initiated its TCP connections.
        WindowsFileIdentity.VerifyLocalFile(file.SafeFileHandle, path);
        if (file.Length > limit) throw new InvalidDataException("Resolver input exceeds the size limit.");
        byte[] bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }
}
