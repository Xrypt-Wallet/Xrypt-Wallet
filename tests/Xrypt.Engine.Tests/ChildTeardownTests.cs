using System.Diagnostics;
using System.Reflection;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that two concurrent stops (a close next to a failed start) end the child once: exactly one of them
/// takes it, kills it and releases its handle.</summary>
public sealed class ChildTeardownTests
{
    /// <summary>Counts how often it is disposed. It never runs, so killing it fails as it would for an exited process.</summary>
    private sealed class CountedProcess : Process
    {
        private int _disposals;

        public int Disposals => Volatile.Read(ref _disposals);

        protected override void Dispose(bool disposing)
        {
            Interlocked.Increment(ref _disposals);
            base.Dispose(disposing);
        }
    }

    private static async Task<int> MostTakersOfOneChild(Func<object> make, Func<object, Task> stop)
    {
        int most = 0;
        for (int i = 0; i < 2000 && most < 2; i++)
        {
            object owner = make();
            var child = new CountedProcess();
            owner.GetType().GetField("_process", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(owner, child);
            using var start = new Barrier(2);
            Task Racer() => Task.Run(async () =>
            {
                start.SignalAndWait();
                await stop(owner);
            });

            await Task.WhenAll(Racer(), Racer());
            most = Math.Max(most, child.Disposals);
        }

        return most;
    }

    [Fact]
    public async Task ConcurrentWalletBackendStopsEndChildOnce()
    {
        Assert.Equal(1, await MostTakersOfOneChild(() => new MoneroProcessManager("monero-wallet-rpc"), o => ((MoneroProcessManager)o).StopAsync()));
    }

    [Fact]
    public async Task ConcurrentTorStopsEndChildOnce()
    {
        string data = Path.Combine(Path.GetTempPath(), "xrt-tor-teardown");
        Assert.Equal(1, await MostTakersOfOneChild(() => new TorProcess("tor", data, socksPort: 1), o => ((TorProcess)o).StopAsync()));
    }
}
