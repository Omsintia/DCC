using DnsCryptControl.Core.Toml;
using DnsCryptControl.Platform;
using Tomlyn;
using Tomlyn.Model;

namespace DnsCryptControl.Service.Windows;

internal static class EasyCryptConfigPolicy
{
    private static readonly string[] ProfileKeys =
    [
        "server_names", "disabled_server_names", "static", "anonymized_dns", "dnscrypt_servers",
        "doh_servers", "odoh_servers", "ipv4_servers", "ipv6_servers", "force_tcp", "pqdnscrypt",
        "ignore_system_dns", "forwarding_rules", "proxy", "http_proxy", "dns64",
        "cert_ignore_timestamp", "offline_mode",
    ];

    internal static PlatformResult CheckEdit(string? current, string candidate, bool easyCrypt)
    {
        var after = TomlConfigDocument.Parse(candidate);
        var before = TomlConfigDocument.Parse(current ?? "");
        var currentMode = before.GetRaw(EasyCryptEngineStatus.ModeKey);
        var nextMode = after.GetRaw(EasyCryptEngineStatus.ModeKey);
        if (nextMode is not null && EasyCryptEngineStatus.Mode(after) is null)
            return Invalid("The Easy Crypt route policy is invalid.");
        if (easyCrypt || currentMode is null && nextMode is null) return PlatformResult.Ok();
        if (!Equals(currentMode, nextMode) || PinIdentity(before) != PinIdentity(after))
            return Invalid("To edit this managed profile, open Easy Crypt on the Dashboard and choose Switch to manual relay settings.");
        return PlatformResult.Ok();
    }

    internal static bool IsPolicyOnlyChange(string? original, string candidate)
    {
        if (original is null) return false;
        var before = TomlConfigDocument.Parse(original);
        var after = TomlConfigDocument.Parse(candidate);
        return EasyCryptEngineStatus.Mode(before) is not null && EasyCryptEngineStatus.Mode(after) is not null &&
            PinIdentity(before) == PinIdentity(after);
    }

    private static string PinIdentity(TomlConfigDocument doc)
    {
        var table = new TomlTable();
        foreach (var key in ProfileKeys)
            if (doc.GetRaw(key) is { } value) table.Add(key, value);
        return TomlSerializer.Serialize(table);
    }

    private static PlatformResult Invalid(string message) => PlatformResult.Fail(PlatformErrorKind.InvalidArgument, message);
}
