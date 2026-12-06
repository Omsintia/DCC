using System.IO;
using System.Security.Cryptography;
using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using DnsCryptControl.Service.State;
using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class NameListPreflightTests
{
    private const string Stamp = "[2026-11-22 00:00:00] ";
    private const string Loaded = Stamp + "[NOTICE] Loading the set of blocking rules from [rules.txt]\n";
    private const string Ready = Stamp + "[NOTICE] Hot reload is disabled\n";
    private const string Fatal = Stamp + "[FATAL] rules.txt:13: compiler error\n";

    [Fact]
    public void Record_with_a_supported_tag_but_no_digest_cannot_authorize_preflight()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var paths = new ProtectedPaths(directory.FullName);
            ManagedFilePermissions.EnsureRoot(paths.BaseDir);
            File.WriteAllBytes(paths.ProxyExeFile, [12, 34, 56]);
            Directory.CreateDirectory(paths.StateDir);
            File.WriteAllText(paths.InstalledBinaryRecordFile, """{"tag":"2.1.21"}""");
            Assert.False(new NameListPreflight(paths).VerifyEngine().Success);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Theory]
    [InlineData("2.1.20", true)]
    [InlineData("v2.1.20", true)]
    [InlineData("2.1.21", true)]
    [InlineData("v2.1.21", true)]
    [InlineData("2.1.16", false)]
    [InlineData("2.1.22", false)]
    [InlineData("2.1.21-rc1", false)]
    public void Regex_preflight_requires_a_verified_binary_of_a_supported_version(string tag, bool supported)
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var paths = new ProtectedPaths(directory.FullName);
            ManagedFilePermissions.EnsureRoot(paths.BaseDir);
            byte[] contents = [12, 34, 56];
            File.WriteAllBytes(paths.ProxyExeFile, contents);
            var preflight = new NameListPreflight(paths);
            Assert.False(preflight.VerifyEngine().Success);
            var record = new InstalledBinaryRecordStore(paths.InstalledBinaryRecordFile);
            record.Record(Convert.ToHexString(SHA256.HashData(contents)), tag);
            Assert.Equal(supported, preflight.VerifyEngine().Success);
            File.WriteAllBytes(paths.ProxyExeFile, [12, 34, 57]);
            Assert.False(preflight.VerifyEngine().Success);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Theory]
    [InlineData(0, Loaded + Stamp + "[ERROR] example [NOTICE] Hot reload is disabled\n")]
    [InlineData(0, Loaded + Stamp + "[NOTICE] Hot reload is disabled for this operation\n")]
    [InlineData(0, Loaded + Stamp + "[NOTICE] Hot reload is disabled")]
    [InlineData(0, "[not a date] [NOTICE] Loading the set of blocking rules from [rules.txt]\n" + Ready)]
    [InlineData(0, Ready + Loaded)]
    [InlineData(0, Loaded + Fatal + Ready)]
    [InlineData(255, Fatal + Loaded)]
    [InlineData(255, Loaded + Stamp + "[CRITICAL] rules.txt:13: warning\n")]
    [InlineData(255, Loaded + Ready + Fatal)]
    [InlineData(255, Loaded + Stamp + "[FATAL] rules.txt:0: compiler error\n")]
    [InlineData(255, Loaded + Stamp + "[FATAL] rules.txt:13: compiler error")]
    public async Task Only_complete_ordered_engine_records_decide_the_outcome(int exitCode, string log)
    {
        var result = await InterpretAsync(exitCode, log, RuleFileKind.BlockedNames);
        Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
    }
    [Theory]
    [InlineData(RuleFileKind.BlockedNames, "blocked_names.blocked_names_file")]
    [InlineData(RuleFileKind.AllowedNames, "allowed_names.allowed_names_file")]
    public void OnlySchedulesAreCopiedFromLiveConfiguration(RuleFileKind kind, string key)
    {
        var live = TomlConfigDocument.Parse("""
            proxy = 'socks5://127.0.0.1:1080'
            log_file = 'live.log'
            [blocked_names]
            blocked_names_file = 'live-rules.txt'
            [sources.my_source]
            urls = ['https://example.invalid']
            [schedules.work]
            mon = [{after='09:00', before='18:00'}]
            """);

        var isolated = TomlConfigDocument.Parse(NameListPreflight.BuildConfig(kind, live));

        Assert.False(isolated.HasErrors);
        Assert.True(isolated.TryGetString(key, out var list));
        Assert.Equal("rules.txt", list);
        Assert.True(isolated.TryGetStringArray("listen_addresses", out var listeners));
        Assert.Empty(listeners);
        Assert.True(isolated.TryGetBool("offline_mode", out var offline) && offline);
        Assert.True(isolated.TryGetLong("netprobe_timeout", out var timeout) && timeout == 0);
        Assert.NotNull(isolated.GetRaw("schedules.work.mon"));
        Assert.Null(isolated.GetRaw("proxy"));
        Assert.Null(isolated.GetRaw("sources"));
        Assert.Null(isolated.GetRaw("log_file"));
    }

    [Fact]
    public async Task AnOrdinaryWarningDoesNotConfirmThatAListWasRejected()
    {
        var result = await InterpretAsync(255, "[2026-11-22 00:00:00] [ERROR] rules.txt:1: skipped rule", RuleFileKind.AllowedNames);
        Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
    }

    [Fact]
    public async Task OnlyAnEngineReportedFatalListLineIdentifiesAnInvalidCandidate()
    {
        const string diagnostic = "[2026-11-22 00:00:00] [NOTICE] Loading the set of blocking rules from [rules.txt]\r\n" +
            "[2026-11-22 00:00:00] [FATAL] rules.txt:3: time range [work] not found\r\n";
        var result = await InterpretAsync(255, diagnostic, RuleFileKind.BlockedNames);
        Assert.Equal(PlatformErrorKind.InvalidArgument, result.Error);
        Assert.Contains("Blocked names, line 3", result.Message, StringComparison.Ordinal);
        Assert.Equal(PlatformErrorKind.OperationFailed, (await InterpretAsync(1, diagnostic, RuleFileKind.BlockedNames)).Error);
        Assert.Equal(PlatformErrorKind.OperationFailed, (await InterpretAsync(255, diagnostic, RuleFileKind.AllowedNames)).Error);
    }

    [Fact]
    public async Task SuccessfulExitWithoutLoadingTheCandidateIsInconclusive()
    {
        var result = await InterpretAsync(0, "Configuration successfully checked", RuleFileKind.AllowedNames);
        Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
    }

    [Fact]
    public async Task The_expected_markers_survive_long_lines_and_large_volumes_of_noise()
    {
        var noise = Stamp + "[ERROR] skipped " + new string('x', 40_000) + "\n";
        var log = noise + Loaded + noise + Ready + noise;
        Assert.True((await InterpretAsync(0, log, RuleFileKind.BlockedNames)).Success);

        var longReason = Stamp + "[FATAL] rules.txt:71: cannot compile " + new string('x', 40_000) + "\n";
        var rejected = await InterpretAsync(255, noise + Loaded + noise + longReason, RuleFileKind.BlockedNames);
        Assert.Equal(PlatformErrorKind.InvalidArgument, rejected.Error);
        Assert.StartsWith("Blocked names, line 71: cannot compile ", rejected.Message);
        Assert.EndsWith("...", rejected.Message);
        Assert.InRange(rejected.Message!.Length, 1, 550);

        var allowed = log.Replace("blocking rules", "allowed names", StringComparison.Ordinal);
        Assert.True((await InterpretAsync(0, allowed, RuleFileKind.AllowedNames)).Success);
        Assert.Equal(PlatformErrorKind.OperationFailed, (await InterpretAsync(0, allowed, RuleFileKind.BlockedNames)).Error);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_fault_in_either_pipe_makes_the_result_inconclusive(bool breakStdout)
    {
        using var stdout = new MemoryStream();
        using var stderr = new StringReader(Loaded + Fatal);
        if (breakStdout) stdout.Dispose();
        else stderr.Dispose();
        var diagnostics = new NameListPreflight.EngineOutput(RuleFileKind.BlockedNames, stdout, stderr, CancellationToken.None);
        var result = await diagnostics.AfterExitAsync(255, TimeSpan.FromSeconds(1));
        Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
    }

    [Fact]
    public async Task A_pipe_left_open_after_exit_has_a_bounded_deadline()
    {
        using var stop = new CancellationTokenSource();
        using var stderr = new WaitingReader();
        var diagnostics = new NameListPreflight.EngineOutput(RuleFileKind.BlockedNames, Stream.Null, stderr, stop.Token);
        try
        {
            var result = await diagnostics.AfterExitAsync(0, TimeSpan.Zero);
            Assert.Equal(PlatformErrorKind.OperationFailed, result.Error);
        }
        finally
        {
            stop.Cancel();
        }
        Assert.Equal(PlatformErrorKind.OperationFailed, (await diagnostics.AfterExitAsync(0, TimeSpan.FromSeconds(1))).Error);
    }

    private sealed class WaitingReader : TextReader
    {
        public override async ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }

    private static async Task<PlatformResult> InterpretAsync(int exitCode, string log, RuleFileKind kind)
    {
        using var stderr = new StringReader(log);
        var diagnostics = new NameListPreflight.EngineOutput(kind, Stream.Null, stderr, CancellationToken.None);
        return await diagnostics.AfterExitAsync(exitCode, TimeSpan.FromSeconds(1));
    }
}
