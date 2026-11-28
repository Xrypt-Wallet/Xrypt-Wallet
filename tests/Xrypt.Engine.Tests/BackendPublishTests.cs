using System.Diagnostics;
using System.Reflection;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a lock during backend startup never leaves that backend running. An open publishes its backend only
/// when no close followed its own, and stops it otherwise.
/// </summary>
[Collection(LiveBackendsCollection.Name)]
public sealed class BackendPublishTests
{
    private static Process Idle() =>
        Process.Start(OperatingSystem.IsWindows()
            ? new ProcessStartInfo("ping", "-n 120 127.0.0.1") { CreateNoWindow = true, RedirectStandardOutput = true }
            : new ProcessStartInfo("sleep", "120"))!;

    private static MoneroProcessManager Tracked(Process child)
    {
        var manager = new MoneroProcessManager("monero-wallet-rpc");
        typeof(MoneroProcessManager).GetField("_process", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(manager, child);
        manager.TrackLive();
        return manager;
    }

    private static MoneroRpcClient Client() => new(new Uri("http://127.0.0.1:9/json_rpc"));

    /// <summary>Opens a separate handle on <paramref name="child"/>, because the manager disposes the handle it receives when it stops.</summary>
    private static Process Watch(Process child) => Process.GetProcessById(child.Id);

    [Fact]
    public async Task LateBackendAfterLockIsStoppedNotPublished()
    {
        await using var service = new MoneroWalletService("monero-wallet-rpc");
        int opening = await service.CloseForOpenAsync(); // the first step of every open
        await service.CloseAsync();                       // a lock arrives while the backend starts

        Process child = Idle();
        using Process watch = Watch(child);
        MoneroProcessManager backend = Tracked(child);
        await Assert.ThrowsAsync<OperationCanceledException>(() => service.PublishOrStopAsync(opening, backend, Client()));

        Assert.False(service.IsOpen);
        Assert.True(watch.WaitForExit(5000), "the backend nobody holds any more should have been stopped");
        Assert.Null(backend.ProcessId); // also forgotten, so a later kill-all does not look for it
    }

    [Fact]
    public async Task PublishedBackendStopsOnNextClose()
    {
        await using var service = new MoneroWalletService("monero-wallet-rpc");
        int opening = await service.CloseForOpenAsync();

        Process child = Idle();
        using Process watch = Watch(child);
        await service.PublishOrStopAsync(opening, Tracked(child), Client());
        Assert.True(service.IsOpen);

        await service.CloseAsync();
        Assert.False(service.IsOpen);
        Assert.True(watch.WaitForExit(5000), "closing should stop the published backend");
    }

    [Fact]
    public async Task OlderOpenLeavesNewerBackendAlone()
    {
        await using var service = new MoneroWalletService("monero-wallet-rpc");
        int older = await service.CloseForOpenAsync();
        int newer = await service.CloseForOpenAsync(); // a second open started in the meantime

        Process newerChild = Idle();
        using Process newerWatch = Watch(newerChild);
        MoneroProcessManager newerBackend = Tracked(newerChild);
        Assert.True(service.TryPublish(newer, newerBackend, Client()));

        Process olderChild = Idle();
        using Process olderWatch = Watch(olderChild);
        MoneroProcessManager olderBackend = Tracked(olderChild);
        Assert.False(service.TryPublish(older, olderBackend, Client()));
        await Assert.ThrowsAsync<OperationCanceledException>(() => service.PublishOrStopAsync(older, olderBackend, Client()));

        Assert.True(olderWatch.WaitForExit(5000), "the older open's own backend should be stopped");
        Assert.True(service.IsOpen);
        Assert.False(newerWatch.HasExited, "the newer open's backend must be left running");
        await service.CloseAsync();
        Assert.True(newerWatch.WaitForExit(5000));
    }
}
