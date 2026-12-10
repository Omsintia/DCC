using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Ipc.Dispatch.Handlers;

public sealed class ApplyConfigHandler(IConfigApplyCoordinator coordinator) : ICommandHandler
{
    public IpcCommandType Command => IpcCommandType.ApplyConfig;

    public string Handle(IpcRequest request)
    {
        if (request.PayloadJson is null || IpcSerializer.DeserializePayload<ApplyConfigPayload>(request.PayloadJson) is not { } p ||
            p.OperationId == Guid.Empty || p.TomlText is null || p.BaseSha256 is not { Length: 64 } || !p.BaseSha256.All(char.IsAsciiHexDigit))
            return IpcSerializer.SerializePayload(Result.Fail(IpcErrorCode.ValidationFailed, "ApplyConfig requires an operation ID, base SHA-256 and configuration text."));

        // The coordinator checks operation identity first. New operations go through schema
        // and protection policy checks there; replaying a terminal receipt cannot mutate state.
        var result = p.EasyCryptPreset
            ? coordinator.ApplyEasyCrypt(p.OperationId, p.BaseSha256, p.TomlText)
            : coordinator.Apply(p.OperationId, p.BaseSha256, p.TomlText);
        return SerializeResult(result);
    }

    internal static string SerializeResult(ConfigApplyResult result) =>
        IpcSerializer.SerializePayload(Result<ConfigApplyResult>.Ok(result with { Message = MessageScrub.Redact(result.Message) }));
}

public sealed class GetConfigApplyResultHandler(IConfigApplyCoordinator coordinator) : ICommandHandler
{
    public IpcCommandType Command => IpcCommandType.GetConfigApplyResult;

    public string Handle(IpcRequest request)
    {
        if (request.PayloadJson is null || IpcSerializer.DeserializePayload<GetConfigApplyResultPayload>(request.PayloadJson) is not { } p ||
            p.OperationId == Guid.Empty)
            return IpcSerializer.SerializePayload(Result.Fail(IpcErrorCode.ValidationFailed, "A configuration apply operation ID is required."));

        return ApplyConfigHandler.SerializeResult(p.OperationId is { } id ? coordinator.GetResult(id) : coordinator.GetLatestResult());
    }
}

public sealed class RestoreConfigApplyHandler(IConfigApplyCoordinator coordinator) : ICommandHandler
{
    public IpcCommandType Command => IpcCommandType.RestoreConfigApply;

    public string Handle(IpcRequest request)
    {
        if (request.PayloadJson is null || IpcSerializer.DeserializePayload<RestoreConfigApplyPayload>(request.PayloadJson) is not { } p ||
            p.OperationId == Guid.Empty)
            return IpcSerializer.SerializePayload(Result.Fail(IpcErrorCode.ValidationFailed, "An operation ID is required for restoration."));
        return ApplyConfigHandler.SerializeResult(coordinator.Restore(p.OperationId));
    }
}
