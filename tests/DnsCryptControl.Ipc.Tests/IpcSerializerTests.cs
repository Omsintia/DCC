using DnsCryptControl.Ipc;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;
using Xunit;

namespace DnsCryptControl.Ipc.Tests;

public class IpcSerializerTests
{
    [Fact]
    public void Requests_require_an_explicit_command_and_security_switches()
    {
        Assert.Null(IpcSerializer.DeserializeRequest("{}"));
        Assert.Null(IpcSerializer.DeserializePayload<SetTogglePayload>("{}"));
        Assert.Null(IpcSerializer.DeserializePayload<EnableProtectionPayload>("{}"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Both_explicit_security_switch_values_round_trip(bool enabled)
    {
        var toggle = new SetTogglePayload(enabled);
        Assert.Equal(toggle, IpcSerializer.DeserializePayload<SetTogglePayload>(IpcSerializer.SerializePayload(toggle)));
        var protection = new EnableProtectionPayload(enabled);
        Assert.Equal(protection, IpcSerializer.DeserializePayload<EnableProtectionPayload>(IpcSerializer.SerializePayload(protection)));
    }

    [Fact]
    public void Request_roundTrips()
    {
        var req = new IpcRequest(IpcCommandType.WriteConfig, "{\"TomlText\":\"max_clients = 1\"}");
        var json = IpcSerializer.Serialize(req);
        var back = IpcSerializer.DeserializeRequest(json);
        Assert.NotNull(back);
        Assert.Equal(IpcCommandType.WriteConfig, back!.Command);
        Assert.Equal(req.PayloadJson, back.PayloadJson);
    }

    [Fact]
    public void Payload_roundTrips()
    {
        var json = IpcSerializer.SerializePayload(new WriteConfigPayload("max_clients = 1", TestSha.Of("old = 1\n")));
        var back = IpcSerializer.DeserializePayload<WriteConfigPayload>(json);
        Assert.NotNull(back);
        Assert.Equal("max_clients = 1", back!.TomlText);
    }

    [Fact]
    public void WriteConfigPayload_v2_roundTrips_tomlText_and_baseSha256()
    {
        // IC-2: BaseSha256 is a required second field, PascalCase on the wire, riding
        // the existing IpcJsonContext registration (no new [JsonSerializable] needed).
        var sha = new string('a', 64);
        var json = IpcSerializer.SerializePayload(new WriteConfigPayload("x", sha));
        Assert.Contains("\"BaseSha256\"", json, StringComparison.Ordinal);
        var back = IpcSerializer.DeserializePayload<WriteConfigPayload>(json);
        Assert.NotNull(back);
        Assert.Equal("x", back!.TomlText);
        Assert.Equal(sha, back.BaseSha256);
    }

    [Fact]
    public void DeserializeRequest_garbage_returnsNull()
    {
        Assert.Null(IpcSerializer.DeserializeRequest("}{ not json"));
    }

    [Fact]
    public void DeserializeRequest_oversizedInput_isRejected()
    {
        // Sized off the cap so it tracks cap changes (a 2 MB literal silently stopped being oversize in v5).
        var huge = "{\"Command\":0,\"PayloadJson\":\"" + new string('a', IpcSerializer.MaxBytes + 64) + "\"}";
        Assert.Null(IpcSerializer.DeserializeRequest(huge));
    }

    [Fact]
    public void DeserializeRequest_unknownProperty_isIgnoredNotThrown()
    {
        // A hostile/extra field must not crash the SYSTEM helper; it is ignored.
        var back = IpcSerializer.DeserializeRequest("{\"Command\":0,\"PayloadJson\":null,\"evil\":\"x\"}");
        Assert.NotNull(back);
        Assert.Equal(IpcCommandType.GetStatus, back!.Command);
    }

    [Fact]
    public void DeserializePayload_garbage_returnsNull()
    {
        Assert.Null(IpcSerializer.DeserializePayload<WriteConfigPayload>("}{ not json"));
    }

    [Fact]
    public void DeserializePayload_oversizedInput_isRejected()
    {
        Assert.Null(IpcSerializer.DeserializePayload<WriteConfigPayload>(new string('a', IpcSerializer.MaxBytes + 64)));
    }

    [Fact]
    public void StatusResponse_payload_roundTrips()
    {
        var json = IpcSerializer.SerializePayload(
            new StatusResponse(ProxyRunning: true, ActiveResolver: "cloudflare", KillSwitchEnabled: false, LeakMitigationsEnabled: true, ProtocolVersion: IpcProtocol.Version, HelperBuild: "test"));
        var back = IpcSerializer.DeserializePayload<StatusResponse>(json);
        Assert.NotNull(back);
        Assert.True(back!.ProxyRunning);
        Assert.Equal("cloudflare", back.ActiveResolver);
        Assert.False(back.KillSwitchEnabled);
        Assert.True(back.LeakMitigationsEnabled);
    }

    [Fact]
    public void ResultOfStatusResponse_roundTrips()
    {
        var ok = Result<StatusResponse>.Ok(new StatusResponse(true, null, false, false, IpcProtocol.Version, "test"));
        var json = IpcSerializer.SerializePayload(ok);
        var back = IpcSerializer.DeserializePayload<Result<StatusResponse>>(json);
        Assert.NotNull(back);
        Assert.True(back!.Success);
        Assert.NotNull(back.Value);
        Assert.True(back.Value!.ProxyRunning);
    }
}
