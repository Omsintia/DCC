using System.Security.Cryptography;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using DnsCryptControl.Service;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Supplychain;
using DnsCryptControl.Service.Windows;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public sealed class NameListStartupRecoveryTests : IDisposable
{
    private readonly ProtectedPaths _paths = new(Directory.CreateTempSubdirectory().FullName);
    private const string Bad = "regex: `private.example`\n";
    private const string Both = "[blocked_names]\nblocked_names_file = 'blocked-names.txt'\n[allowed_names]\nallowed_names_file = 'allowed-names.txt'\n";

    private sealed class Proxy : IProxyServiceController
    {
        public int Launches { get; private set; }
        public PlatformResult Next { get; init; } = PlatformResult.Ok();
        public PlatformResult Start() { Launches++; return Next; }
        public PlatformResult Restart() { Launches++; return Next; }
        public PlatformResult Stop() => throw new NotSupportedException();
        public PlatformResult Install() => throw new NotSupportedException();
        public PlatformResult Uninstall() => throw new NotSupportedException();
        public PlatformResult<ProxyServiceState> GetState() => throw new NotSupportedException();
    }

    public NameListStartupRecoveryTests() => ManagedFilePermissions.EnsureRoot(_paths.BaseDir);

    public void Dispose() => Directory.Delete(_paths.BaseDir, recursive: true);

    private IntegrityGatedProxyServiceController Gate(Proxy proxy, Func<RuleFileKind, PlatformResult> check)
    {
        var bytes = new byte[] { 1, 2, 3 };
        File.WriteAllBytes(_paths.ProxyExeFile, bytes);
        var record = new InstalledBinaryRecordStore(_paths.InstalledBinaryRecordFile);
        record.Record(Convert.ToHexString(SHA256.HashData(bytes)), "2.1.20");
        var store = new FileSystemConfigStore(_paths, (kind, _, _) => check(kind));
        return new(proxy, new BinaryIntegrityGate(_paths, record), store,
            NullLogger<IntegrityGatedProxyServiceController>.Instance, store.LaunchWithNameListRecovery);
    }

    private static PlatformResult Rejected() =>
        PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "Blocked names, line 7: private.example could not compile");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Launch_removes_only_rejected_managed_wiring_and_keeps_private_rule_text_out_of_the_notice(bool restart)
    {
        const string config = "# operator note\n" + Both
            + "[blacklist]\nblacklist_file = './blocked-names.txt'\n[whitelist]\nwhitelist_file = 'external.txt'\n";
        File.WriteAllText(_paths.ConfigFile, config);
        var rejectedPath = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        File.WriteAllText(rejectedPath, Bad);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.AllowedNames), "ordinary.test\n");
        var proxy = new Proxy();
        var checkedLists = new List<RuleFileKind>();
        var gate = Gate(proxy, kind => { checkedLists.Add(kind); return Rejected(); });
        var result = restart ? gate.Restart() : gate.Start();
        Assert.True(result.Success, result.Message);
        Assert.Equal(1, proxy.Launches);
        Assert.Equal(new[] { RuleFileKind.BlockedNames }, checkedLists);
        Assert.Equal(Bad, File.ReadAllText(rejectedPath));

        var saved = File.ReadAllText(_paths.ConfigFile);
        var doc = TomlConfigDocument.Parse(saved);
        Assert.Null(doc.GetRaw("blocked_names.blocked_names_file"));
        Assert.Null(doc.GetRaw("blacklist.blacklist_file"));
        Assert.Equal("allowed-names.txt", doc.GetRaw("allowed_names.allowed_names_file"));
        Assert.Equal("external.txt", doc.GetRaw("whitelist.whitelist_file"));
        Assert.Contains("# operator note", saved, StringComparison.Ordinal);
        Assert.Contains("blocked-names.txt", saved, StringComparison.Ordinal);
        Assert.Contains("line 7", saved, StringComparison.Ordinal);
        Assert.DoesNotContain("private.example", saved, StringComparison.Ordinal);

        Assert.True(gate.Start().Success);
        Assert.Equal(saved, File.ReadAllText(_paths.ConfigFile));
        Assert.Single(checkedLists);
    }

    [Fact]
    public void Infrastructure_failure_after_one_rejection_leaves_both_wired_and_never_stops_the_proxy()
    {
        File.WriteAllText(_paths.ConfigFile, Both);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames), Bad);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.AllowedNames), Bad);
        var proxy = new Proxy();
        var gate = Gate(proxy, kind => kind == RuleFileKind.BlockedNames ? Rejected()
            : PlatformResult.Fail(PlatformErrorKind.Timeout, "offline validation timed out"));
        var result = gate.Restart();
        Assert.False(result.Success);
        Assert.Equal(PlatformErrorKind.Timeout, result.Error);
        Assert.Equal(Both, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(0, proxy.Launches);
    }

    [Fact]
    public void Valid_regex_and_external_wiring_leave_configuration_bytes_intact()
    {
        var config = "# leave this alone\r\n[whitelist]\r\nwhitelist_file = 'blocked-names.txt'\r\n[blocked_names]\r\nblocked_names_file = '../external.txt'\r\n";
        File.WriteAllText(_paths.ConfigFile, config);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames), "regex: `valid`");
        var checks = new List<RuleFileKind>();
        var gate = Gate(new Proxy(), kind => { checks.Add(kind); return PlatformResult.Ok(); });
        Assert.True(gate.Start().Success);
        Assert.Equal(new[] { RuleFileKind.BlockedNames }, checks);
        Assert.Equal(config, File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void Unrelated_proxy_restart_failure_is_reported_with_the_repaired_config_and_original_list_intact()
    {
        const string inline = "blocked_names = { log_format = 'tsv', blocked_names_file = 'blocked-names.txt' } # keep\n";
        File.WriteAllText(_paths.ConfigFile, inline);
        var path = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        File.WriteAllText(path, Bad);
        var proxy = new Proxy { Next = PlatformResult.Fail(PlatformErrorKind.OperationFailed, "SCM unavailable") };
        var result = Gate(proxy, _ => Rejected()).Restart();
        Assert.Equal("SCM unavailable", result.Message);
        Assert.Equal(1, proxy.Launches);
        var saved = File.ReadAllText(_paths.ConfigFile);
        Assert.Null(TomlConfigDocument.Parse(saved).GetRaw("blocked_names.blocked_names_file"));
        Assert.Contains("log_format = 'tsv'", saved, StringComparison.Ordinal);
        Assert.Contains("# keep", saved, StringComparison.Ordinal);
        Assert.Equal(Bad, File.ReadAllText(path));
        Assert.Contains(Directory.GetFiles(_paths.BackupsDir, "*.bak"), backup => File.ReadAllText(backup) == inline);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Concurrent_repair_during_the_last_engine_check_prevents_stale_unwiring(bool configChanged)
    {
        File.WriteAllText(_paths.ConfigFile, Both);
        var blocked = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        File.WriteAllText(blocked, Bad);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.AllowedNames), "regex: `allowed`\n");
        var proxy = new Proxy();
        var allowedChecks = 0;
        var gate = Gate(proxy, kind =>
        {
            if (kind == RuleFileKind.BlockedNames) return Rejected();
            // The second valid-list check is the final validation of the proposed repaired TOML.
            if (++allowedChecks == 2)
            {
                if (configChanged) File.WriteAllText(_paths.ConfigFile, "# operator edit\n" + Both);
                else File.WriteAllText(blocked, "ordinary.example\n");
            }
            return PlatformResult.Ok();
        });
        var result = gate.Restart();
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal(0, proxy.Launches);
        Assert.Equal(configChanged ? "# operator edit\n" + Both : Both, File.ReadAllText(_paths.ConfigFile));
        Assert.Equal(configChanged ? Bad : "ordinary.example\n", File.ReadAllText(blocked));
    }

    [Fact]
    public void Simultaneous_rejections_leave_one_private_text_free_notice_per_managed_file()
    {
        File.WriteAllText(_paths.ConfigFile, Both);
        foreach (var kind in new[] { RuleFileKind.BlockedNames, RuleFileKind.AllowedNames })
            File.WriteAllText(_paths.RuleFilePath(kind), Bad);
        var result = Gate(new Proxy(), _ => Rejected()).Start();
        Assert.True(result.Success, result.Message);
        var saved = File.ReadAllText(_paths.ConfigFile);
        Assert.DoesNotContain("private.example", saved, StringComparison.Ordinal);
        Assert.Equal(2, saved.Split('\n').Count(l => l.StartsWith("# DnsCryptControl startup recovery: ", StringComparison.Ordinal)));
        foreach (var name in new[] { "blocked-names.txt", "allowed-names.txt" })
            Assert.Contains(name + " was disabled", saved, StringComparison.Ordinal);
    }

    [Fact]
    public void Successful_check_cannot_restart_with_a_different_list_written_during_validation()
    {
        const string wired = "[allowed_names]\nallowed_names_file = 'allowed-names.txt'\n";
        File.WriteAllText(_paths.ConfigFile, wired);
        var path = _paths.RuleFilePath(RuleFileKind.AllowedNames);
        File.WriteAllText(path, "regex: `ok`\n");
        var proxy = new Proxy();
        var result = Gate(proxy, _ =>
        {
            File.WriteAllText(path, "regex: malformed\n");
            return PlatformResult.Ok();
        }).Restart();
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal(0, proxy.Launches);
        Assert.Equal(wired, File.ReadAllText(_paths.ConfigFile));
    }
}
