using System.Diagnostics;
using System.Reflection;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that every backend of the program is ended before sleep, whichever screen owns it.</summary>
[Collection(LiveBackendsCollection.Name)]
public sealed class BackendKillAllTests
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

    [Fact]
    public async Task KillAllNowEndsUnownedBackendsAndIsRepeatable()
    {
        // This manager belongs to a short-lived check (seed generation or an import check) rather than an open wallet.
        using Process one = Idle();
        using Process two = Idle();
        MoneroProcessManager a = Tracked(one);
        MoneroProcessManager b = Tracked(two);

        MoneroWalletService.KillAllBackendsNow();
        Assert.True(one.WaitForExit(5000), "the first backend should be gone");
        Assert.True(two.WaitForExit(5000), "the second backend should be gone");
        MoneroWalletService.KillAllBackendsNow();

        await a.StopAsync();
        await b.StopAsync();
    }

    [Fact]
    public async Task KillAllNowSkipsStoppedManager()
    {
        using Process child = Idle();
        MoneroProcessManager manager = Tracked(child);
        await manager.StopAsync(); // ends its child and drops it from the live set

        using Process other = Idle();
        try
        {
            MoneroWalletService.KillAllBackendsNow();
            Assert.False(other.WaitForExit(500), "a process that is not a tracked backend must be left alone");
        }
        finally
        {
            other.Kill();
        }
    }
}
