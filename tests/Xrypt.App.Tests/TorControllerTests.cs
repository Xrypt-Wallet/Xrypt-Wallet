using System.Collections.Concurrent;
using Avalonia.Threading;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>
/// SPEC-1.0.9 D14: unit tests of the built-in Tor's state machine without a real tor. A start that cannot run fails
/// closed (Failed, no SOCKS address, an exception for the caller), unknown bridge settings never start tor, a stop
/// returns to Off, and each wallet opened through Tor gets a SOCKS port of its own in turn (circuit isolation).
/// </summary>
public sealed class TorControllerTests
{
    private static string FakeTor => Path.Combine(Path.GetTempPath(), "xrypt-no-such-dir", OperatingSystem.IsWindows() ? "tor.exe" : "tor");

    private static TorController NewController(Func<TorBridgeChoice>? bridges = null) =>
        new(() => Path.Combine(Path.GetTempPath(), "xrypt-no-such-dir"), () => Path.GetTempPath(), () => FakeTor, () => true, bridges);

    [Fact]
    public Task AFailedStartFailsClosed() => UiThread.RunAsync(async () =>
    {
        TorController tor = NewController();
        int created = 0;
        tor.NewProcess = (binary, _, _, walletPorts) =>
        {
            created++;
            Assert.Equal(FakeTor, binary);
            Assert.Equal(TorController.WalletPortCount, walletPorts.Length);
            throw new IOException("no tor in the tests");
        };

        TorNotReadyException ex = await Assert.ThrowsAsync<TorNotReadyException>(() => tor.EnsureStartedAsync());
        Assert.Equal(1, created);
        Assert.StartsWith("Tor did not start", ex.Message, StringComparison.Ordinal);
        Assert.Equal(TorState.Failed, tor.State);
        Assert.False(tor.IsReady);
        Assert.False(tor.IsStarting);
        Assert.Equal(string.Empty, tor.SocksAddress); // nothing to send node traffic to
        Assert.Equal(ex.Message, tor.StatusText);

        // A second try starts again rather than reporting an old address.
        await Assert.ThrowsAsync<TorNotReadyException>(() => tor.EnsureStartedAsync());
        Assert.Equal(2, created);
        await tor.StopAsync();
    });

    [Fact]
    public Task UnknownBridgeSettingsNeverStartTor() => UiThread.RunAsync(async () =>
    {
        TorController tor = NewController(() => new TorBridgeChoice(string.Empty, [], Unknown: true));
        tor.NewProcess = (_, _, _, _) => throw new InvalidOperationException("tor was started");
        TorNotReadyException ex = await Assert.ThrowsAsync<TorNotReadyException>(() => tor.EnsureStartedAsync());
        Assert.Equal(TorController.BridgesUnknownText, ex.Message);
        Assert.Equal(TorState.Failed, tor.State);
        Assert.Equal(string.Empty, tor.SocksAddress);
        await tor.StopAsync();
    });

    [Fact]
    public Task StopReturnsToOff() => UiThread.RunAsync(async () =>
    {
        TorController tor = NewController();
        tor.ShowForPreview(TorState.Failed, detail: "Tor stopped on its own.");
        await tor.StopAsync();
        Assert.Equal(TorState.Off, tor.State);
        Assert.Equal(string.Empty, tor.SocksAddress);
        Assert.False(tor.StopInFlight);
        Assert.Equal("Tor is off.", tor.StatusText);
    });

    [Fact]
    public Task EachWalletGetsItsOwnSocksPortInTurn() => UiThread.RunAsync(() =>
    {
        TorController tor = NewController();
        const string Shared = "127.0.0.1:9150";
        Assert.Equal(Shared, tor.WalletSocksAddress(Shared)); // no wallet ports yet: the shared one

        int[] ports = [.. Enumerable.Range(39151, TorController.WalletPortCount)];
        tor.ShowForPreview(TorState.Ready, socks: Shared, walletPorts: ports);
        string[] given = [.. Enumerable.Range(0, TorController.WalletPortCount).Select(_ => tor.WalletSocksAddress(Shared))];
        Assert.Equal(TorController.WalletPortCount, given.Distinct().Count()); // one port per open wallet
        Assert.DoesNotContain(Shared, given);
        Assert.All(given, a => Assert.StartsWith("127.0.0.1:", a, StringComparison.Ordinal));

        // The next wallet (or the same one opened again) takes the next port, so it gets new circuits.
        Assert.Equal(given[0], tor.WalletSocksAddress(Shared));
        Assert.Equal(given[1], tor.WalletSocksAddress(Shared));
        return Task.CompletedTask;
    });

    /// <summary>A start waits for a stop in progress. No connection saved meanwhile keeps Tor off.</summary>
    [Fact]
    public Task NoConnectionSavedWhileAStartWaitsKeepsTorOff() => UiThread.RunAsync(async () =>
    {
        bool offline = false;
        int created = 0;
        var tor = new TorController(() => Path.GetTempPath(), () => Path.GetTempPath(), () => "/bin/tor", () => true, null, () => offline);
        tor.NewProcess = (_, _, _, _) =>
        {
            created++;
            Thread.Sleep(200); // the start is under way when the stop comes
            throw new IOException("no tor in the tests");
        };
        Task first = tor.EnsureStartedAsync();
        Task stop = tor.StopAsync();
        Assert.True(tor.StopInFlight);
        int before = created;
        Task waiting = tor.EnsureStartedAsync(); // a wallet that opens, for example
        offline = true;
        await Assert.ThrowsAnyAsync<Exception>(() => first);
        await stop;
        await Assert.ThrowsAsync<TorNotReadyException>(() => waiting);
        Assert.Equal(before, created);
    });

    [Fact]
    public void RestartsResetOnlyAfterAStableRun()
    {
        long stable = (long)TorController.StableAfter.TotalMilliseconds;
        Assert.Equal(2, TorController.RestartsSoFar(2, readySince: null, now: 10_000));
        Assert.Equal(2, TorController.RestartsSoFar(2, readySince: 1_000, now: 1_000 + stable - 1));
        Assert.Equal(0, TorController.RestartsSoFar(2, readySince: 1_000, now: 1_000 + stable));
    }

    /// <summary>
    /// Runs test bodies on one thread that owns Avalonia's UI dispatcher, as the program's UI thread does, with every
    /// continuation brought back to it, so the controller's checks of <see cref="Dispatcher.CheckAccess"/> pass without a
    /// window.
    /// </summary>
    private static class UiThread
    {
        private static readonly BlockingCollection<(SendOrPostCallback Callback, object? State)> Queue = [];
        private static readonly Thread Pump = StartPump();

        private static Thread StartPump()
        {
            var thread = new Thread(() =>
            {
                SynchronizationContext.SetSynchronizationContext(new QueueContext());
                _ = Dispatcher.UIThread; // the dispatcher belongs to the thread that first asks for it
                foreach ((SendOrPostCallback callback, object? state) in Queue.GetConsumingEnumerable())
                {
                    callback(state);
                }
            })
            { IsBackground = true, Name = "TorControllerTests UI" };
            thread.Start();
            return thread;
        }

        public static Task RunAsync(Func<Task> body)
        {
            _ = Pump;
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Queue.Add((_ =>
            {
                try
                {
                    Assert.True(Dispatcher.UIThread.CheckAccess(), "the test runs on the UI thread");
                    body().ContinueWith(t =>
                    {
                        if (t.Exception is { } failure)
                        {
                            done.TrySetException(failure.InnerExceptions);
                        }
                        else
                        {
                            done.TrySetResult();
                        }
                    }, TaskScheduler.Default);
                }
                catch (Exception ex)
                {
                    done.TrySetException(ex);
                }
            }, null));
            return done.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }

        private sealed class QueueContext : SynchronizationContext
        {
            public override void Post(SendOrPostCallback d, object? state) => Queue.Add((d, state));

            public override SynchronizationContext CreateCopy() => this;
        }
    }
}
