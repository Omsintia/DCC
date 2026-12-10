using DnsCryptControl.Ipc.Commands;
using DnsCryptControl.Ipc.Serialization;
using DnsCryptControl.Platform;
using Xunit;

namespace DnsCryptControl.Ipc.Tests;

public sealed class CheckPostQuantumHandlerTests
{
    [Fact]
    public void MissingLocalInputsReturnAnActionableErrorWithoutLeakingThePath()
    {
        var dispatcher = TestHandlerRegistry.BuildDispatcher(new FakeProxyServiceController(), new FakeConfigStore(),
            postQuantum: new MissingCatalogChecker());
        var request = new IpcRequest(IpcCommandType.CheckPostQuantum,
            IpcSerializer.SerializePayload(new CheckPostQuantumPayload(["alpha"])));
        var result = IpcSerializer.DeserializePayload<Result<PostQuantumServerResult[]>>(
            dispatcher.Dispatch(IpcSerializer.Serialize(request)));
        Assert.NotNull(result);
        Assert.False(result.Success);
        Assert.Equal(IpcErrorCode.NotFound, result.Code);
        Assert.Null(result.Value);
        Assert.Contains("signed resolver list", result.Message);
        Assert.DoesNotContain("private-test-folder", result.Message);
    }

    private sealed class MissingCatalogChecker : IPostQuantumChecker
    {
        public PlatformResult<PostQuantumServerResult[]> Check(string[] serverNames) =>
            PlatformResult<PostQuantumServerResult[]>.Fail(PlatformErrorKind.NotFound,
                @"The file C:\private-test-folder\public-resolvers.md was missing.");
    }

    [Fact]
    public void OnlyValidBoundedNamesReachTheCheckerAndTheTypedResponseRoundTrips()
    {
        var recorder = new RecordingPostQuantumChecker();
        var dispatcher = TestHandlerRegistry.BuildDispatcher(new FakeProxyServiceController(), new FakeConfigStore(), postQuantum: recorder);
        string Submit(string[] names) => dispatcher.Dispatch(IpcSerializer.Serialize(new IpcRequest(IpcCommandType.CheckPostQuantum,
            IpcSerializer.SerializePayload(new CheckPostQuantumPayload(names)))));
        foreach (var names in new[] { Array.Empty<string>(), new[] { "host:443" }, new[] { "bad/name" }, Enumerable.Repeat("a", 41).ToArray() })
            Assert.Equal(IpcErrorCode.ValidationFailed, IpcSerializer.DeserializePayload<Result>(Submit(names))!.Code);
        Assert.Empty(recorder.Names);
        var result = IpcSerializer.DeserializePayload<Result<PostQuantumServerResult[]>>(Submit(["alpha","ALPHA","beta"]));
        Assert.Equal(["alpha","beta"], recorder.Names);
        Assert.True(result!.Success);
        Assert.All(result.Value!, row => Assert.Equal(PostQuantumState.BehindRelay, row.State));
    }
}
