using System.Text;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.PostQuantum;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;
using DnsCryptControl.Service.Windows;

namespace DnsCryptControl.Service.Tests;

public sealed class PostQuantumCatalogTests : IDisposable
{
    private sealed class Firewall : IFirewallRuleStore
    {
        public IReadOnlyCollection<string> Names { get; set; } = [];
        public bool UnreadableRule { get; set; }
        public IReadOnlyCollection<string> ListNames() => Names;
        public IReadOnlyCollection<string> ListNamesForEgress() => UnreadableRule ? throw new InvalidOperationException("Cannot read firewall rule") : Names;
        public void Add(FirewallRuleDescriptor rule) => throw new NotSupportedException();
        public void Remove(string name) => throw new NotSupportedException();
    }

    private readonly ProtectedPaths _paths = new(Path.Combine(Path.GetTempPath(), $"dcc-pq-sources-{Guid.NewGuid():N}"));
    private readonly Firewall _firewall = new();
    private readonly PostQuantumCatalog _catalog;
    private const string Name = "dnscry.pt-adelaide-ipv4";
    private static string Config(string file = "public-resolvers.md", string? key = null, string prefix = "") =>
        $"[sources.catalog]\nurls=['https://example.invalid/catalog']\ncache_file='{file}'\nminisign_key='{key ?? ResolverListSignature.PinnedResolverListKeyBase64}'\nprefix='{prefix}'";

    public PostQuantumCatalogTests()
    {
        Directory.CreateDirectory(_paths.BaseDir);
        WriteBundle("public-resolvers.md", "public-resolvers.md");
        File.WriteAllText(_paths.ConfigFile, Config(), new UTF8Encoding(true));
        _catalog = new PostQuantumCatalog(_paths, new ProtectionStateStore(_paths.ProtectionStateFile), _firewall);
    }

    private void WriteBundle(string from, string to)
    {
        foreach (string suffix in new[] { "", ".minisig" })
        {
            using var embedded = typeof(ProtectedPaths).Assembly.GetManifestResourceStream(from + suffix)!;
            using var file = File.Create(Path.Combine(_paths.BaseDir, to + suffix));
            embedded.CopyTo(file);
        }
    }

    [Fact]
    public void Only_the_signed_configured_cache_supplies_an_address_and_its_name_prefix_is_respected()
    {
        File.WriteAllText(_paths.ConfigFile, Config(prefix: "approved-"));
        using var lease = _catalog.Open();
        Assert.Null(lease.Policy.Decide(Name, lease.KillSwitch).DirectTarget);
        var checkedRow = lease.Policy.Decide("approved-" + Name, lease.KillSwitch);
        Assert.NotNull(checkedRow.DirectTarget);
        Assert.StartsWith("sdns://", checkedRow.Stamp);
        Assert.Throws<IOException>(() => { using var write = File.OpenWrite(_paths.ConfigFile); });
        Assert.Throws<IOException>(() => { using var write = File.OpenWrite(Path.Combine(_paths.BaseDir, "public-resolvers.md")); });
    }

    [Fact]
    public void Previously_verified_cache_is_reverified_if_bytes_change_or_filename_binding_changes()
    {
        using (_catalog.Open()) { }
        File.AppendAllText(Path.Combine(_paths.BaseDir, "public-resolvers.md"), "\n# changed");
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
        WriteBundle("relays.md", "public-resolvers.md");
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
    }

    [Fact]
    public void A_custom_signing_key_or_custom_path_never_becomes_helper_authority()
    {
        File.WriteAllText(_paths.ConfigFile, Config(key: "untrusted"));
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
        File.WriteAllText(_paths.ConfigFile, Config(file: "../another/public-resolvers.md"));
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
        File.WriteAllText(_paths.ConfigFile, Config() + "\nformat='unsupported'");
        Assert.Throws<InvalidDataException>(() => { using var lease = _catalog.Open(); });
    }

    [Fact]
    public void A_partially_installed_switch_is_armed_and_incomplete_firewall_visibility_prevents_egress()
    {
        _firewall.Names = [FirewallKillSwitch.RuleNameTcp853];
        using (var lease = _catalog.Open()) Assert.True(lease.KillSwitch);
        _firewall.UnreadableRule = true;
        Assert.Throws<InvalidOperationException>(() => _catalog.Open());
    }

    [Fact]
    public void Corrupt_or_incomplete_protection_intent_never_silently_means_unarmed()
    {
        Directory.CreateDirectory(_paths.StateDir);
        foreach (var json in new[] { "{", "{}", "{\"protectionEnabled\":true}" })
        {
            File.WriteAllText(_paths.ProtectionStateFile, json);
            Assert.Throws<InvalidDataException>(() => _catalog.Open());
        }
    }

    [Fact]
    public void Pending_apply_and_a_later_unaccepted_TOML_edit_cannot_remove_a_privacy_gate()
    {
        var journal = new ManagedFileTransaction(_paths);
        var operation = Guid.NewGuid();
        Assert.True(journal.BeginApply(operation, new string('a', 64), true).Success);
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
        Assert.True(journal.MarkRestarting(operation).Success);
        Assert.True(journal.Complete(operation, ManagedTransactionPhase.Applied).Success);
        using (_catalog.Open()) { }
        File.AppendAllText(_paths.ConfigFile, "\n");
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
    }

    [Fact]
    public void Oversized_signed_source_is_refused_before_parsing()
    {
        using (var file = File.OpenWrite(Path.Combine(_paths.BaseDir, "public-resolvers.md")))
            file.SetLength(DnsCryptControl.Core.Sources.ResolverListParser.MaxFileChars + 1);
        Assert.Throws<InvalidDataException>(() => _catalog.Open());
    }

    [Fact]
    public void A_cache_with_an_additional_hard_link_is_not_a_single_managed_file()
    {
        // Both paths are fixed test leaves under this fixture's private temporary folder.
        var setup = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            WorkingDirectory = _paths.BaseDir, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
        };
        foreach (string arg in new[] { "/d", "/c", "mklink", "/h", "other.md", "public-resolvers.md" }) setup.ArgumentList.Add(arg);
        using var process = System.Diagnostics.Process.Start(setup)!;
        Assert.True(process.WaitForExit(5000));
        Assert.Equal(0, process.ExitCode);
        Assert.Throws<IOException>(() => { using var lease = _catalog.Open(); });
    }

    public void Dispose()
    {
        Directory.Delete(_paths.BaseDir, true);
        GC.SuppressFinalize(this);
    }
}
