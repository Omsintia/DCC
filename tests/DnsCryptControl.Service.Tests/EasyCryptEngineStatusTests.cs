using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public sealed class EasyCryptEngineStatusTests
{
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    [Fact]
    public void Read_uses_exact_engine_generation_and_configuration()
    {
        var status = EasyCryptEngineStatus.Parse(Proof("xwing", Now.AddSeconds(-1)), 42, Hash,
            "require_xwing", Now.AddMinutes(-1), Now);

        Assert.Equal("xwing", status?.State);
        Assert.Equal("easy-crypt-1-example", status?.Resolver);
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("classic", Now), 42, Hash,
            "require_xwing", Now.AddMinutes(-1), Now));
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("xwing", Now), 43, Hash,
            "require_xwing", Now.AddMinutes(-1), Now));
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("xwing", Now), 42, new string('0', 64),
            "require_xwing", Now.AddMinutes(-1), Now));
    }

    [Fact]
    public void Read_rejects_stale_untrusted_or_wrong_generation_state()
    {
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("xwing", Now.AddMinutes(-1)), 42, Hash,
            "require_xwing", Now.AddMinutes(-2), Now));
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("xwing", Now.AddSeconds(-5)), 42, Hash,
            "require_xwing", Now.AddSeconds(-2), Now));
        Assert.Null(EasyCryptEngineStatus.Parse(Proof("safe", Now), 42, Hash,
            "require_xwing", Now.AddMinutes(-1), Now));
        Assert.Null(EasyCryptEngineStatus.Parse("{}", 42, Hash,
            "require_xwing", Now.AddMinutes(-1), Now));
        Assert.Equal("blocked", EasyCryptEngineStatus.Parse(Proof("blocked", Now), 42, Hash,
            "require_xwing", Now.AddMinutes(-1), Now)?.State);
    }

    [Fact]
    public void Managed_profile_can_only_be_replaced_through_easy_crypt()
    {
        const string strict = "easy_crypt_mode = 'require_xwing'\nserver_names = ['easy-crypt-1-example']\n";
        const string fallback = "easy_crypt_mode = 'prefer_xwing'\nserver_names = ['easy-crypt-1-example']\n";
        Assert.False(EasyCryptConfigPolicy.CheckEdit(strict, fallback, easyCrypt: false).Success);
        Assert.False(EasyCryptConfigPolicy.CheckEdit(strict, "server_names = ['example']\n", easyCrypt: false).Success);
        Assert.False(EasyCryptConfigPolicy.CheckEdit(strict, strict + "[forwarding_rules]\nforwarding_rules_file = 'forwarding-rules.txt'\n",
            easyCrypt: false).Success);
        Assert.True(EasyCryptConfigPolicy.CheckEdit(strict, strict + "cache = false\n", easyCrypt: false).Success);
        Assert.True(EasyCryptConfigPolicy.CheckEdit(strict, fallback, easyCrypt: true).Success);
        Assert.True(EasyCryptConfigPolicy.IsPolicyOnlyChange(fallback, strict));
        Assert.False(EasyCryptConfigPolicy.IsPolicyOnlyChange(fallback, strict.Replace("example", "other", StringComparison.Ordinal)));
    }

    private static string Proof(string state, DateTimeOffset time) => $$"""
        { "version": 1, "pid": 42, "configSha256": "{{Hash}}", "mode": "require_xwing",
          "state": "{{state}}", "updatedUtc": "{{time:O}}", "resolver": "easy-crypt-1-example" }
        """;
}
