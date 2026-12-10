using DnsCryptControl.Core.Sources;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;

namespace DnsCryptControl.Ipc.Dispatch.Handlers;

public sealed class CheckPostQuantumHandler(IPostQuantumChecker checker) : ICommandHandler
{
    public IpcCommandType Command => IpcCommandType.CheckPostQuantum;

    public string Handle(IpcRequest request)
    {
        if (request.PayloadJson is not { Length: <= 24576 } json ||
            IpcSerializer.DeserializePayload<CheckPostQuantumPayload>(json)?.ServerNames is not
                { Length: > 0 and <= IPostQuantumChecker.MaxServers } names ||
            names.Any(name => name is null || !ServerNamePolicy.IsAllowedName(name)))
            return IpcSerializer.SerializePayload(Result.Fail(IpcErrorCode.ValidationFailed,
                $"Choose between 1 and {IPostQuantumChecker.MaxServers} valid resolver names."));

        var result = checker.Check(names.Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
        return IpcSerializer.SerializePayload(result.Success && result.Value is not null
            ? Result<PostQuantumServerResult[]>.Ok(result.Value)
            : Result<PostQuantumServerResult[]>.Fail(PlatformResultMapping.ToIpc(result.Error),
                result.Error == PlatformErrorKind.NotFound
                    ? "The saved configuration or a signed resolver list is missing."
                    : "The helper could not check the selected resolvers."));
    }
}
