using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;
using DnsCryptControl.Service;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class FileSystemConfigStoreTests : IDisposable
{
    private readonly string _temp = Path.Combine(Path.GetTempPath(), "DnsCryptCtlTest_" + Guid.NewGuid().ToString("N"));
    private readonly FileSystemConfigStore _store;
    private readonly ProtectedPaths _paths;

    public FileSystemConfigStoreTests()
    {
        _paths = new ProtectedPaths(_temp);
        _store = new FileSystemConfigStore(_paths);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_temp)) Directory.Delete(_temp, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }

    [Fact]
    public void WriteConfig_thenRead_roundTrips()
    {
        Assert.True(_store.WriteConfig("max_clients = 1\n").Success);
        var read = _store.ReadConfig();
        Assert.True(read.Success);
        Assert.Equal("max_clients = 1\n", read.Value);
    }

    [Fact]
    public void WriteConfig_rejects_a_live_file_when_users_have_write_access()
    {
        const string original = "max_clients = 1\n";
        Assert.True(_store.WriteConfig(original).Success);
        var file = new FileInfo(_paths.ConfigFile);
        var security = file.GetAccessControl(AccessControlSections.Access);
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.WriteData, AccessControlType.Allow));
        file.SetAccessControl(security);

        var result = _store.WriteConfig("max_clients = 2\n");

        Assert.False(result.Success);
        Assert.Equal(original, File.ReadAllText(_paths.ConfigFile));
    }

    [Fact]
    public void CaptureObservation_rejectsAnOversizedConfigEvenWithLoggingEnabled()
    {
        Directory.CreateDirectory(_paths.BaseDir);
        File.WriteAllText(_paths.ConfigFile, "[query_log]\nfile = 'query.log'\n#" +
            new string('x', 2 * IpcSerializer.MaxBytes));
        using var watcher = new DnsAttributionWatcher(NullLogger<DnsAttributionWatcher>.Instance,
            startEtw: false, captureEnabled: false);

        _store.ObserveQueryCapture(watcher.SetCaptureEnabled);
        watcher.GetSince(0);

        Assert.False(watcher.IsSessionRequested);
    }

    [Fact]
    public void ConfigPublication_stopsCaptureAndRejectsDelayedWorkAcrossRestart()
    {
        using var watcher = new DnsAttributionWatcher(NullLogger<DnsAttributionWatcher>.Instance,
            startEtw: false, captureEnabled: false);
        _store.ObserveQueryCapture(watcher.SetCaptureEnabled);
        Assert.Empty(watcher.GetSince(0).Records);
        Assert.False(watcher.IsSessionRequested);

        const string enabled = "[query_log]\nfile = 'query.log'\n";
        Assert.True(_store.WriteConfig(enabled).Success);
        Assert.False(watcher.IsSessionRequested);
        watcher.GetSince(0);
        var previousGeneration = watcher.CaptureGeneration;
        Assert.NotNull(previousGeneration);
        watcher.HandleQueryEvent(4242, "first.example");
        Assert.Single(watcher.GetSince(0).Records);

        var rejected = _store.WriteConfigIfBaseMatches("[query_log]\n", new string('0', 64));
        Assert.Equal(PlatformErrorKind.Conflict, rejected.Error);
        Assert.Single(watcher.GetSince(0).Records);

        Assert.True(_store.WriteConfig("[query_log]\n").Success);
        Assert.False(watcher.IsSessionRequested);
        watcher.HandleQueryEvent(previousGeneration, 4242, "late.example");
        var stopped = watcher.GetSince(0);
        Assert.Equal(1, stopped.LastSeq);
        Assert.Empty(stopped.Records);
        Assert.False(watcher.IsSessionRequested);

        Assert.True(_store.WriteConfig(enabled).Success);
        Assert.Empty(watcher.GetSince(0).Records);
        watcher.HandleQueryEvent(previousGeneration, 4242, "late.example");
        watcher.HandleQueryEvent(4242, "second.example");

        Assert.Equal("second.example", Assert.Single(watcher.GetSince(0).Records).QueryName);
    }

    [Fact]
    public void ReadConfig_whenAbsent_returnsNotFound()
    {
        var read = _store.ReadConfig();
        Assert.False(read.Success);
        Assert.Equal(PlatformErrorKind.NotFound, read.Error);
    }

    [Fact]
    public void WriteConfig_overExisting_createsBackupOfPrevious()
    {
        _store.WriteConfig("first = 1\n");
        _store.WriteConfig("second = 2\n");

        Assert.Equal("second = 2\n", File.ReadAllText(_paths.ConfigFile));
        var backups = Directory.GetFiles(_paths.BackupsDir);
        Assert.NotEmpty(backups);
        Assert.Contains(backups, b => File.ReadAllText(b) == "first = 1\n");
    }

    [Fact]
    public void PlaceOdohSourceCaches_writesAllFourFiles_byteExact_matchingTheEmbeddedAssets()
    {
        // The proxy verifies each .md against its detached .minisig with the pinned key, so the placed
        // bytes MUST equal the embedded copy exactly — a single re-encoded byte breaks the signature.
        Assert.True(_store.PlaceOdohSourceCaches().Success);

        var asm = typeof(FileSystemConfigStore).Assembly;
        foreach (var name in new[] { "odoh-servers.md", "odoh-servers.md.minisig", "odoh-relays.md", "odoh-relays.md.minisig" })
        {
            var placed = Path.Combine(_temp, name);
            Assert.True(File.Exists(placed), $"{name} was not placed");

            using var stream = asm.GetManifestResourceStream(name);
            Assert.NotNull(stream);
            using var ms = new MemoryStream();
            stream!.CopyTo(ms);
            var expected = ms.ToArray();

            Assert.NotEmpty(expected);
            Assert.Equal(expected, File.ReadAllBytes(placed)); // BYTE-EXACT
        }
    }

    [Fact]
    public void PlaceOdohSourceCaches_placesTheSignedOdohLists_withTheirExpectedContent()
    {
        Assert.True(_store.PlaceOdohSourceCaches().Success);
        Assert.Contains("Oblivious DoH servers", File.ReadAllText(Path.Combine(_temp, "odoh-servers.md")), StringComparison.Ordinal);
        Assert.Contains("Oblivious DoH relays", File.ReadAllText(Path.Combine(_temp, "odoh-relays.md")), StringComparison.Ordinal);
        Assert.True(File.Exists(Path.Combine(_temp, "odoh-servers.md.minisig")));
        Assert.True(File.Exists(Path.Combine(_temp, "odoh-relays.md.minisig")));
    }

    // ── EnsureDefaultSourceCaches (fresh-install brick fix) ───────────────────

    [Fact]
    public void EnsureDefaultSourceCaches_whenAbsent_placesBothFiles_byteExact_matchingTheEmbeddedAssets()
    {
        Assert.True(_store.EnsureDefaultSourceCaches().Success);

        var asm = typeof(FileSystemConfigStore).Assembly;
        foreach (var name in new[] { "public-resolvers.md", "public-resolvers.md.minisig" })
        {
            var placed = Path.Combine(_temp, name);
            Assert.True(File.Exists(placed), $"{name} was not placed");

            using var stream = asm.GetManifestResourceStream(name);
            Assert.NotNull(stream);
            using var ms = new MemoryStream();
            stream!.CopyTo(ms);
            var expected = ms.ToArray();

            Assert.NotEmpty(expected);
            Assert.Equal(expected, File.ReadAllBytes(placed)); // BYTE-EXACT
        }
    }

    [Fact]
    public void EnsureDefaultSourceCaches_alsoSeedsTheRelaysList_byteExact()
    {
        // Anonymized DNSCrypt has NO relays without this: relays.md is a separate list from
        // public-resolvers.md, so it must be seeded too or the Anonymized DNS relay picker is empty.
        Assert.True(_store.EnsureDefaultSourceCaches().Success);

        var asm = typeof(FileSystemConfigStore).Assembly;
        foreach (var name in new[] { "relays.md", "relays.md.minisig" })
        {
            var placed = Path.Combine(_temp, name);
            Assert.True(File.Exists(placed), $"{name} was not seeded");

            using var stream = asm.GetManifestResourceStream(name);
            Assert.NotNull(stream);
            using var ms = new MemoryStream();
            stream!.CopyTo(ms);
            Assert.Equal(ms.ToArray(), File.ReadAllBytes(placed)); // BYTE-EXACT
        }
    }

    [Fact]
    public void EnsureDefaultSourceCaches_reseedsRelays_evenWhenTheResolverListAlreadyVerifies()
    {
        // Independence lock: a valid public-resolvers cache must NOT mask a missing relays cache —
        // otherwise an install that lost only relays.md would silently have no anonymization relays,
        // with no self-heal. Each pair is verified and seeded on its own.
        Assert.True(_store.EnsureDefaultSourceCaches().Success); // seeds both pairs
        File.Delete(Path.Combine(_temp, "relays.md"));           // lose ONLY the relays cache
        File.Delete(Path.Combine(_temp, "relays.md.minisig"));

        Assert.True(_store.EnsureDefaultSourceCaches().Success); // public-resolvers still verifies...

        Assert.True(File.Exists(Path.Combine(_temp, "relays.md")), "relays.md must be re-seeded");
        Assert.True(File.Exists(Path.Combine(_temp, "relays.md.minisig")), "relays.md.minisig must be re-seeded");
    }

    [Fact]
    public void EnsureDefaultSourceCaches_whenPairVerifies_isANoOp_andNeverOverwrites()
    {
        // A VERIFYING existing pair is typically a fresher cache the proxy downloaded itself (the
        // proxy pins the same key) — seeding must never rewrite it. Seed the bundled pair first,
        // then prove a second ensure does not touch the files (no rewrite => mtime unchanged and
        // no new backups).
        Assert.True(_store.EnsureDefaultSourceCaches().Success);
        var md = Path.Combine(_temp, "public-resolvers.md");
        var stamp = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(md, stamp);

        Assert.True(_store.EnsureDefaultSourceCaches().Success);

        Assert.Equal(stamp, File.GetLastWriteTimeUtc(md)); // untouched, not re-placed
    }

    [Fact]
    public void EnsureDefaultSourceCaches_whenHalfThePairIsMissing_replacesBothFiles()
    {
        // A lone .md without its .minisig is as FATAL to the proxy as no cache at all, so an
        // incomplete pair is restored to the consistent bundled copy.
        ManagedFilePermissions.EnsureRoot(_temp);
        File.WriteAllText(Path.Combine(_temp, "public-resolvers.md"), "orphaned-md-without-signature\n");

        Assert.True(_store.EnsureDefaultSourceCaches().Success);

        Assert.True(File.Exists(Path.Combine(_temp, "public-resolvers.md.minisig")));
        Assert.DoesNotContain("orphaned-md-without-signature",
            File.ReadAllText(Path.Combine(_temp, "public-resolvers.md")), StringComparison.Ordinal);
        Assert.Contains("# public-resolvers", File.ReadAllText(Path.Combine(_temp, "public-resolvers.md")), StringComparison.Ordinal);
    }

    [Fact]
    public void EnsureDefaultSourceCaches_whenPairIsPresentButCorrupt_restoresTheBundledCopy()
    {
        // A complete-but-INVALID pair (truncated/torn .md, mismatched .minisig) is behaviorally
        // identical to no cache for the proxy — a mere existence check would preserve it forever
        // (a recurring brick with no self-heal), so the health check is signature verification.
        Assert.True(_store.EnsureDefaultSourceCaches().Success);
        var md = Path.Combine(_temp, "public-resolvers.md");
        File.WriteAllText(md, "truncated garbage that no longer matches the signature\n");

        Assert.True(_store.EnsureDefaultSourceCaches().Success);

        Assert.Contains("# public-resolvers", File.ReadAllText(md), StringComparison.Ordinal); // restored
    }

    [Fact]
    public void WriteRuleFile_writesToFixedName()
    {
        Assert.True(_store.WriteRuleFile(RuleFileKind.BlockedNames, "ads.example\n").Success);
        Assert.Equal("ads.example\n", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames)));
    }

    [Fact]
    public void WriteConfig_preservesAdjacentFilesOnSuccessfulAndFailedReplacement()
    {
        Assert.True(_store.WriteConfig("max_clients = 1\n").Success);
        var adjacent = _paths.ConfigFile + ".tmp";
        File.WriteAllText(adjacent, "pre-existing file");
        Assert.True(_store.WriteConfig("max_clients = 2\n").Success);
        Assert.Equal("pre-existing file", File.ReadAllText(adjacent));

        File.SetAttributes(_paths.ConfigFile, FileAttributes.ReadOnly);
        try
        {
            Assert.False(_store.WriteConfig("max_clients = 3\n").Success);
            Assert.Equal("max_clients = 2\n", File.ReadAllText(_paths.ConfigFile));
            Assert.Equal("pre-existing file", File.ReadAllText(adjacent));
        }
        finally
        {
            File.SetAttributes(_paths.ConfigFile, FileAttributes.Normal);
        }
    }

    [Fact]
    public void ManagedRuleWrites_canRecoverOriginalBytesAcrossStoreInstances()
    {
        ManagedFilePermissions.EnsureRoot(_paths.BaseDir);
        var path = _paths.RuleFilePath(RuleFileKind.BlockedNames);
        var original = Encoding.UTF8.GetPreamble().Concat("old.example\r\n"u8.ToArray()).ToArray();
        File.WriteAllBytes(path, original);
        Assert.True(_store.WriteRuleFile(RuleFileKind.BlockedNames, "new.example\n").Success);
        var reopened = new FileSystemConfigStore(_paths);
        Assert.True(reopened.WriteRuleFile(RuleFileKind.BlockedNames, "newer.example\n").Success);
        Assert.True(reopened.WriteRuleFile(RuleFileKind.CaptivePortals, "portal.example\n").Success);
        var transaction = new ManagedFileTransaction(_paths);
        Assert.Equal(ManagedTransactionPhase.Staged, transaction.Inspect().Value!.Phase);
        Assert.True(transaction.BeginApply(Guid.NewGuid(), new string('a', 64), true).Success);
        Assert.True(transaction.Restore().Success);
        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.False(File.Exists(_paths.RuleFilePath(RuleFileKind.CaptivePortals)));
    }

    // ---- E1(c): real-filesystem WriteRuleFile — backup / atomic replace / SafePath / rollback ----
    //
    // IC-15c: the rule-file WRITE path must be exercised on a real disk, never validated through the
    // in-memory FakeConfigStore alone (the 5c bug-#2 faked-seam trap). These pin the same
    // transactional guarantees the config write has, but for the .txt write the Filtering tab rides.

    [Fact]
    public void WriteRuleFile_overExisting_backsUpThePrevious_andReplacesAtomically()
    {
        var path = _paths.RuleFilePath(RuleFileKind.BlockedNames);

        Assert.True(_store.WriteRuleFile(RuleFileKind.BlockedNames, "old.example\n").Success);
        Assert.True(_store.WriteRuleFile(RuleFileKind.BlockedNames, "new.example\n").Success);

        // The atomic replace committed the new content...
        Assert.Equal("new.example\n", File.ReadAllText(path));
        // ...and the prior content was backed up (never lost), exactly like the config path.
        var backups = Directory.GetFiles(_paths.BackupsDir);
        Assert.NotEmpty(backups);
        Assert.Contains(backups, b => File.ReadAllText(b) == "old.example\n");
        // No .tmp file is left behind after a successful commit.
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void WriteRuleFile_firstWrite_whenNoPreviousFile_makesNoBackup()
    {
        // The very first write has nothing to back up (File.Move path, not File.Replace).
        Assert.True(_store.WriteRuleFile(RuleFileKind.Cloaking, "example.com 10.0.0.1\n").Success);

        Assert.Equal("example.com 10.0.0.1\n", File.ReadAllText(_paths.RuleFilePath(RuleFileKind.Cloaking)));
        // BackupsDir is created but holds nothing for a first-write.
        var backups = Directory.Exists(_paths.BackupsDir) ? Directory.GetFiles(_paths.BackupsDir) : Array.Empty<string>();
        Assert.Empty(backups);
    }

    [Fact]
    public void WriteRuleFile_confinesEveryKindToTheBaseDir_noTraversal()
    {
        // SafePath confinement: every closed-enum kind resolves to a fixed leaf DIRECTLY under BaseDir
        // (never a subdirectory, never an escape). This proves the kind→name map can't smuggle a path
        // component — the CWE-22-by-construction guarantee, verified against the real resolved paths.
        foreach (RuleFileKind kind in Enum.GetValues<RuleFileKind>())
        {
            var resolved = Path.GetFullPath(_paths.RuleFilePath(kind));
            var parent = Path.GetDirectoryName(resolved);
            Assert.Equal(Path.GetFullPath(_temp), parent); // leaf sits exactly in BaseDir
            Assert.StartsWith(Path.GetFullPath(_temp) + Path.DirectorySeparatorChar, resolved, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void WriteRuleFile_whenCommitFails_rollsBackToThePreviousContent()
    {
        var path = _paths.RuleFilePath(RuleFileKind.BlockedIps);
        Assert.True(_store.WriteRuleFile(RuleFileKind.BlockedIps, "10.0.0.0/8\n").Success);

        // Force the atomic replace to fail by making the committed target read-only, then confirm the
        // rollback restored the previous content (CWE-367: a failed write never corrupts the live file).
        File.SetAttributes(path, FileAttributes.ReadOnly);
        try
        {
            var result = _store.WriteRuleFile(RuleFileKind.BlockedIps, "192.168.0.0/16\n");
            Assert.False(result.Success);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
        }
        finally
        {
            File.SetAttributes(path, FileAttributes.Normal);
        }

        Assert.Equal("10.0.0.0/8\n", File.ReadAllText(path)); // unchanged — rolled back
        Assert.False(File.Exists(path + ".tmp")); // the temp was cleaned up by RollBack
    }

    [Fact]
    public void WriteRuleFile_null_content_throwsArgumentNull()
    {
        // IC-3: the store guards its own argument (a null body is a caller bug, never a partial write).
        Assert.Throws<ArgumentNullException>(() => _store.WriteRuleFile(RuleFileKind.AllowedNames, null!));
    }

    [Fact]
    public void WriteConfig_whenTempCommitFails_rollsBackToPrevious()
    {
        _store.WriteConfig("good = 1\n");
        // Make the target read-only to force the atomic replace to fail, exercising rollback.
        File.SetAttributes(_paths.ConfigFile, FileAttributes.ReadOnly);
        try
        {
            var result = _store.WriteConfig("attempted = 2\n");
            Assert.False(result.Success);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
        }
        finally
        {
            File.SetAttributes(_paths.ConfigFile, FileAttributes.Normal);
        }
        Assert.Equal("good = 1\n", File.ReadAllText(_paths.ConfigFile)); // unchanged
    }

    [Fact]
    public void RuleFilePath_hasMappingForEveryKind()
    {
        foreach (RuleFileKind kind in System.Enum.GetValues<RuleFileKind>())
        {
            var path = _paths.RuleFilePath(kind); // must not throw for any defined member
            Assert.False(string.IsNullOrWhiteSpace(path));
        }
    }

    // ---- B2: compare-and-swap write (BE-6 optimistic concurrency, IC-9/IC-10) ----

    private const string ProxiedForward = "example.org $PROXY:192.0.2.4:53\n";

    [Fact]
    public void ManagedCloak_preventsDisablingPtrIfItsRemovalMakesAReverseLookupLoop()
    {
        const string rules = "host.example 192.0.2.1\n=1.2.0.192.in-addr.arpa 1.2.0.192.in-addr.arpa";
        const string wired = "cloaking_rules = './cloaking-rules.txt'\n";
        Assert.True(_store.WriteConfig("cloak_ptr = true\n").Success);
        Assert.True(_store.WriteRuleFile(RuleFileKind.Cloaking, rules).Success);
        Assert.True(_store.WriteConfig(wired + "cloak_ptr = true\n").Success);
        var result = _store.WriteConfigIfBaseMatches(wired + "cloak_ptr = false\n", Sha256HexOfFile(_paths.ConfigFile));
        Assert.Equal(PlatformErrorKind.InvalidArgument, result.Error);
        Assert.Equal(wired + "cloak_ptr = true\n", _store.ReadConfig().Value);
        Assert.True(_store.WriteConfig("cloak_ptr = false\n").Success);
    }

    [Fact]
    public void RegexConfigSave_detectsAnExternalConfigChangeDuringTheEngineCheck()
    {
        const string newer = "max_clients = 22\n";
        Assert.True(_store.WriteConfig("max_clients = 10\n").Success);
        File.WriteAllText(_paths.RuleFilePath(RuleFileKind.BlockedNames), "regex: `example`");
        var store = new FileSystemConfigStore(_paths, (_, _, _) =>
        {
            File.WriteAllText(_paths.ConfigFile, newer);
            return PlatformResult.Ok();
        });
        var result = store.WriteConfigIfBaseMatches("[blocked_names]\nblocked_names_file = 'blocked-names.txt'\n",
            Sha256HexOfFile(_paths.ConfigFile));
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Equal(newer, _store.ReadConfig().Value);
    }

    [Fact]
    public void RegexSave_checksTheActualCandidateScheduleAndAllowsUnwiringOrRepair()
    {
        const string rules = "regex: `example` @work\n";
        const string scheduled = "[schedules.work]\nmon = [{after='08:00',before='17:00'}]\n";
        const string wired = "[blocked_names]\nblocked_names_file = './allowed-names.txt'\n";
        var store = new FileSystemConfigStore(_paths, (kind, raw, config) =>
        {
            Assert.Equal(RuleFileKind.AllowedNames, kind);
            Assert.Equal(rules, raw);
            return config.GetRaw("schedules.work") is null
                ? PlatformResult.Fail(PlatformErrorKind.InvalidArgument, "schedule missing")
                : PlatformResult.Ok();
        });
        Assert.True(store.WriteConfig(scheduled).Success);
        Assert.True(store.WriteRuleFile(RuleFileKind.AllowedNames, rules).Success);
        Assert.True(store.WriteConfig(wired + scheduled).Success);
        Assert.Equal(PlatformErrorKind.InvalidArgument, store.WriteConfig(wired).Error);
        Assert.Equal(wired + scheduled, File.ReadAllText(_paths.ConfigFile));
        Assert.True(store.WriteConfig("max_clients = 1\n").Success);
        Assert.True(store.WriteRuleFile(RuleFileKind.AllowedNames, "ordinary.example\n").Success);
    }

    [Theory]
    [InlineData(RuleFileKind.BlockedNames)]
    [InlineData(RuleFileKind.AllowedNames)]
    public void RegexSave_withoutAnAuthenticatedEngine_preservesThePreviousRuleFile(RuleFileKind kind)
    {
        const string previous = "old.example\n";
        Assert.True(_store.WriteRuleFile(kind, previous).Success);

        var result = _store.WriteRuleFile(kind, "regex: `[a-z]+`");

        Assert.False(result.Success);
        Assert.Equal(previous, File.ReadAllText(_paths.RuleFilePath(kind)));
    }

    [Theory]
    [InlineData("blocked_names", RuleFileKind.BlockedNames)]
    [InlineData("allowed_names", RuleFileKind.AllowedNames)]
    public void RegexConfigSave_rechecksAPreexistingManagedListBeforeWiringIt(string section, RuleFileKind kind)
    {
        const string previous = "max_clients = 10\n";
        Assert.True(_store.WriteConfig(previous).Success);
        var path = _paths.RuleFilePath(kind);
        File.WriteAllText(path, "regex: `[`\n");
        var candidate = $"[{section}]\n{section}_file = '{Path.GetFileName(path)}'\n";

        var result = _store.WriteConfigIfBaseMatches(candidate, Sha256HexOfFile(_paths.ConfigFile));

        Assert.False(result.Success);
        Assert.Equal(previous, File.ReadAllText(_paths.ConfigFile));
    }

    [Theory]
    [InlineData("forwarding-rules.txt")]
    [InlineData(".\\forwarding-rules.txt")]
    [InlineData("FORWARDING-RULES.TXT")]
    public void ManagedForwarding_wiringStagedProxiedRules_requiresMainProxy(string relativePath)
    {
        const string previous = "max_clients = 10\n";
        Assert.True(_store.WriteConfig(previous).Success);
        Assert.True(_store.WriteRuleFile(RuleFileKind.Forwarding, ProxiedForward).Success);
        var candidate = $"forwarding_rules = '{relativePath}'\nhttp_proxy = 'http://127.0.0.1:8080'\n";

        var rejected = _store.WriteConfigIfBaseMatches(candidate, Sha256HexOfFile(_paths.ConfigFile));

        Assert.Equal(PlatformErrorKind.InvalidArgument, rejected.Error);
        Assert.Contains("proxy", rejected.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(previous, File.ReadAllText(_paths.ConfigFile));
        Assert.True(_store.WriteConfigIfBaseMatches(candidate + "proxy = 'socks5://127.0.0.1:1080'\n",
            Sha256HexOfFile(_paths.ConfigFile)).Success);
    }

    [Fact]
    public void ManagedForwarding_activeRules_validateRuleEditsAndAllowUnwiring()
    {
        const string previous = "example.org 192.0.2.4:53\n";
        var path = _paths.RuleFilePath(RuleFileKind.Forwarding);
        Assert.True(_store.WriteRuleFile(RuleFileKind.Forwarding, previous).Success);
        Assert.True(_store.WriteConfig($"forwarding_rules = '{path}'\n").Success);

        var rejected = _store.WriteRuleFile(RuleFileKind.Forwarding, ProxiedForward);

        Assert.Equal(PlatformErrorKind.InvalidArgument, rejected.Error);
        Assert.Equal(previous, File.ReadAllText(path));
        Assert.True(_store.WriteConfigIfBaseMatches("max_clients = 10\n", Sha256HexOfFile(_paths.ConfigFile)).Success);
        Assert.True(_store.WriteRuleFile(RuleFileKind.Forwarding, ProxiedForward).Success);
    }

    [Fact]
    public void ManagedForwarding_externalRulePath_isNeverReadByStore()
    {
        Assert.True(_store.WriteRuleFile(RuleFileKind.Forwarding, ProxiedForward).Success);
        Assert.True(_store.WriteConfig("forwarding_rules = 'external/forwarding-rules.txt'\n").Success);
    }

    /// <summary>Lowercase hex SHA-256 of a text's UTF-8 bytes (the IC-9 shape).</summary>
    private static string Sha256HexOf(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    /// <summary>Lowercase hex SHA-256 of the exact current on-disk file BYTES (IC-9:
    /// the base sha is always over raw bytes, never a re-encoded string).</summary>
    private static string Sha256HexOfFile(string path) =>
        Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    [Fact]
    public void WriteConfigIfBaseMatches_whenShaMatches_writes_andBacksUpPrevious()
    {
        Assert.True(_store.WriteConfig("first = 1\n").Success);
        var baseSha = Sha256HexOfFile(_paths.ConfigFile);

        var result = _store.WriteConfigIfBaseMatches("second = 2\n", baseSha);

        Assert.True(result.Success);
        Assert.Equal("second = 2\n", File.ReadAllText(_paths.ConfigFile));
        Assert.Contains(Directory.GetFiles(_paths.BackupsDir), b => File.ReadAllText(b) == "first = 1\n");
    }

    [Fact]
    public void WriteConfigIfBaseMatches_whenShaMismatches_returnsConflict_andFileUntouched()
    {
        Assert.True(_store.WriteConfig("first = 1\n").Success);
        var staleSha = Sha256HexOf("some other bytes entirely\n");

        var result = _store.WriteConfigIfBaseMatches("second = 2\n", staleSha);

        Assert.False(result.Success);
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        // IC-10: the UI shows this verbatim — pin the exact human-actionable message.
        Assert.Equal("config file changed on disk since it was loaded — reload before saving", result.Message);
        Assert.Equal("first = 1\n", File.ReadAllText(_paths.ConfigFile)); // untouched
        Assert.Empty(Directory.GetFiles(_paths.BackupsDir)); // reject path never reached the write machinery
    }

    [Fact]
    public void WriteConfigIfBaseMatches_whenFileAbsent_returnsConflict_namingTheMissingFile()
    {
        var result = _store.WriteConfigIfBaseMatches("a = 1\n", Sha256HexOf("anything\n"));

        Assert.False(result.Success);
        Assert.Equal(PlatformErrorKind.Conflict, result.Error);
        Assert.Contains("missing", result.Message, StringComparison.Ordinal);
        Assert.Contains("dnscrypt-proxy.toml", result.Message, StringComparison.Ordinal); // names the file
        Assert.False(File.Exists(_paths.ConfigFile)); // nothing was created
    }

    public static TheoryData<string> MalformedShas => new()
    {
        "",                        // empty
        "abc",                     // far too short
        new string('a', 63),       // one char short
        new string('a', 65),       // one char long
        new string('a', 63) + "g", // 64 chars but not hex
    };

    [Theory]
    [MemberData(nameof(MalformedShas))]
    public void WriteConfigIfBaseMatches_withMalformedSha_returnsInvalidArgument_andFileUntouched(string badSha)
    {
        Assert.True(_store.WriteConfig("first = 1\n").Success);

        var result = _store.WriteConfigIfBaseMatches("second = 2\n", badSha);

        Assert.False(result.Success);
        Assert.Equal(PlatformErrorKind.InvalidArgument, result.Error); // a caller bug, NOT a Conflict
        Assert.Equal("first = 1\n", File.ReadAllText(_paths.ConfigFile)); // untouched
        Assert.Empty(Directory.GetFiles(_paths.BackupsDir));
    }

    [Fact]
    public void WriteConfigIfBaseMatches_withUppercaseSha_stillMatches()
    {
        Assert.True(_store.WriteConfig("first = 1\n").Success);
        var upperSha = Sha256HexOfFile(_paths.ConfigFile).ToUpperInvariant();

        var result = _store.WriteConfigIfBaseMatches("second = 2\n", upperSha);

        Assert.True(result.Success); // caller hex casing is normalized, never a false Conflict
        Assert.Equal("second = 2\n", File.ReadAllText(_paths.ConfigFile));
    }
}
