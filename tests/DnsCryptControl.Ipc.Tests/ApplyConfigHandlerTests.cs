using System.Text;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Ipc.Tests;

public class ApplyConfigHandlerTests
{
    private static readonly string BaseSha = new('a', 64);
    private static string Apply(Guid id, string sha, string text) => IpcSerializer.Serialize(
        new(IpcCommandType.ApplyConfig, IpcSerializer.SerializePayload(new ApplyConfigPayload(id, sha, text))));

    [Fact]
    public void Registered_commands_preserve_identity_and_lookup_is_read_only()
    {
        var store = new FakeConfigStore();
        var apply = new TestConfigApplyCoordinator();
        var dispatcher = TestHandlerRegistry.BuildDispatcher(new FakeProxyServiceController(), store, configApply: apply);
        var id = Guid.NewGuid();
        var result = IpcSerializer.DeserializePayload<Result<ConfigApplyResult>>(dispatcher.Dispatch(Apply(id, BaseSha, "cache = true")));
        Assert.Equal(new ConfigApplyResult(id, ConfigApplyState.Applied), result!.Value);
        Assert.Equal(new ApplyConfigPayload(id, BaseSha, "cache = true"), Assert.Single(apply.Writes));
        var read = IpcSerializer.Serialize(new(IpcCommandType.GetConfigApplyResult, IpcSerializer.SerializePayload(new GetConfigApplyResultPayload(id))));
        var lookedUp = IpcSerializer.DeserializePayload<Result<ConfigApplyResult>>(dispatcher.Dispatch(read));
        Assert.Equal(ConfigApplyState.Restored, lookedUp!.Value!.State);
        Assert.Equal(id, Assert.Single(apply.Lookups));
        var latest = IpcSerializer.Serialize(new(IpcCommandType.GetConfigApplyResult,
            IpcSerializer.SerializePayload(new GetConfigApplyResultPayload(null))));
        Assert.Equal(id, IpcSerializer.DeserializePayload<Result<ConfigApplyResult>>(dispatcher.Dispatch(latest))!.Value!.OperationId);
        Assert.Empty(apply.Restores);
        var restore = IpcSerializer.Serialize(new(IpcCommandType.RestoreConfigApply,
            IpcSerializer.SerializePayload(new RestoreConfigApplyPayload(id))));
        Assert.Equal(ConfigApplyState.Restored, IpcSerializer.DeserializePayload<Result<ConfigApplyResult>>(dispatcher.Dispatch(restore))!.Value!.State);
        Assert.Equal(id, Assert.Single(apply.Restores));
        Assert.Single(apply.Writes);
        Assert.Empty(store.CasWrites);
    }

    [Fact]
    public void Invalid_operation_identity_and_malformed_base_never_reach_the_coordinator()
    {
        var apply = new TestConfigApplyCoordinator();
        var dispatcher = TestHandlerRegistry.BuildDispatcher(new FakeProxyServiceController(), new FakeConfigStore(), configApply: apply);
        foreach (var frame in new[] { Apply(Guid.Empty, BaseSha, "cache = true"), Apply(Guid.NewGuid(), "bad", "cache = true") })
            Assert.Equal(IpcErrorCode.ValidationFailed, IpcSerializer.DeserializePayload<Result>(dispatcher.Dispatch(frame))!.Code);
        Assert.Empty(apply.Writes);
        var missingId = IpcSerializer.Serialize(new(IpcCommandType.RestoreConfigApply, "{}"));
        Assert.Equal(IpcErrorCode.ValidationFailed, IpcSerializer.DeserializePayload<Result>(dispatcher.Dispatch(missingId))!.Code);
        Assert.Empty(apply.Restores);
    }

    [Fact]
    public void One_MiB_applies_to_the_actual_utf8_envelope_at_the_dispatcher()
    {
        var apply = new TestConfigApplyCoordinator();
        var dispatcher = TestHandlerRegistry.BuildDispatcher(new FakeProxyServiceController(), new FakeConfigStore(), configApply: apply);
        var frame = Apply(Guid.NewGuid(), BaseSha, "# é \"\\\ncache = true");
        frame += new string(' ', IpcSerializer.MaxConfigRequestBytes - Encoding.UTF8.GetByteCount(frame));
        Assert.True(IpcSerializer.DeserializePayload<Result<ConfigApplyResult>>(dispatcher.Dispatch(frame))!.Success);
        Assert.Equal(IpcErrorCode.ValidationFailed, IpcSerializer.DeserializePayload<Result>(dispatcher.Dispatch(frame + " "))!.Code);
        Assert.Single(apply.Writes);
    }
}
