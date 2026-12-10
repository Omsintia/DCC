using DnsCryptControl.Core.Sources;
using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;

namespace DnsCryptControl.Ipc.Dispatch.Handlers;

internal sealed class ProbeEasyCryptHandler(Func<EasyCryptProbePayload, Result<EasyCryptProbeResponse>> probe) : ICommandHandler
{
    public IpcCommandType Command => IpcCommandType.ProbeEasyCrypt;

    public string Handle(IpcRequest request)
    {
        var payload = request.PayloadJson is null
            ? null
            : IpcSerializer.DeserializePayload<EasyCryptProbePayload>(request.PayloadJson);
        if (payload is null || payload.Preset is not
            (EasyCryptPreset.Anonymized or EasyCryptPreset.Oblivious or EasyCryptPreset.AnonymizedPostQuantum))
            return IpcSerializer.SerializePayload(Result<EasyCryptProbeResponse>.Fail(
                IpcErrorCode.ValidationFailed, "Choose an Easy Crypt relay preset."));
        return IpcSerializer.SerializePayload(probe(payload));
    }
}
