using Xunit;

namespace Xrypt.App.Tests;

/// <summary>The Linux lock watch against a fake bus: which signals lock the wallet, the order of the sleep sequence (the
/// delay lock taken at start, held while the wallet locks, released only afterwards, taken again on wake), and what is
/// reported when a part of the bus is missing.</summary>
public sealed class LinuxLockMonitorTests
{
    private const string FreeDesktop = "org.freedesktop.ScreenSaver";
    private const string Gnome = "org.gnome.ScreenSaver";

    /// <summary>Counts what the watch asked the program to do. Jobs run at once, on the thread that raised the signal.</summary>
    private sealed class Probe
    {
        public int Locks;
        public int Sleeps;
        public Action OnSleep = () => { };
        public Func<Action, Task> RunOnUi = work => { work(); return Task.CompletedTask; };
    }

    private static LinuxLockMonitor Make(FakeLockBus bus, Probe probe, double sleepWaitSeconds = 4) =>
        new(bus, work => probe.RunOnUi(work), () => Interlocked.Increment(ref probe.Locks), () =>
        {
            Interlocked.Increment(ref probe.Sleeps);
            probe.OnSleep();
        }, TimeSpan.FromSeconds(sleepWaitSeconds));

    [Fact]
    public async Task StartTakesTheDelayLockAndWatchesEverything()
    {
        var bus = new FakeLockBus();
        using LinuxLockMonitor monitor = Make(bus, new Probe());
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session && status.Sleep && status.Delay);
        Assert.Null(status.Problem);
        Assert.Equal(1, bus.Held);
        Assert.Equal(
            ["connect-system", "watch-lock /org/freedesktop/login1/session/_31", "watch-sleep", "take", "connect-session", "watch-saver " + FreeDesktop, "watch-saver " + Gnome],
            bus.Calls);
    }

    [Fact]
    public async Task TheLockSignalLocksTheWallet()
    {
        var bus = new FakeLockBus();
        var probe = new Probe();
        using LinuxLockMonitor monitor = Make(bus, probe);
        await monitor.StartAsync();

        bus.RaiseLock();
        Assert.True(Wait.Until(() => probe.Locks == 1));
        Assert.Equal(0, probe.Sleeps);
    }

    [Theory]
    [InlineData(FreeDesktop)]
    [InlineData(Gnome)]
    public async Task AScreenSaverBecomingActiveLocksButBecomingInactiveDoesNot(string saver)
    {
        var bus = new FakeLockBus();
        var probe = new Probe();
        using LinuxLockMonitor monitor = Make(bus, probe);
        await monitor.StartAsync();

        bus.RaiseActiveChanged(saver, false);
        Assert.Equal(0, probe.Locks);
        bus.RaiseActiveChanged(saver, true); // a screen saver that only blanks counts, as the owner decided
        Assert.True(Wait.Until(() => probe.Locks == 1));
        bus.RaiseActiveChanged(saver, false);
        Assert.Equal(1, probe.Locks);
    }

    [Fact]
    public async Task SleepLocksFirstAndOnlyThenReleasesTheDelayLock()
    {
        var bus = new FakeLockBus();
        var probe = new Probe { RunOnUi = work => Task.Run(work) };
        int heldWhileLocking = -1;
        var inside = new ManualResetEventSlim();
        var letGo = new ManualResetEventSlim();
        probe.OnSleep = () =>
        {
            heldWhileLocking = bus.Held;
            inside.Set();
            Assert.True(letGo.Wait(TimeSpan.FromSeconds(10)));
        };
        using LinuxLockMonitor monitor = Make(bus, probe);
        await monitor.StartAsync();

        bus.RaisePrepareForSleep(true);
        Assert.True(inside.Wait(TimeSpan.FromSeconds(10)));
        Thread.Sleep(200);
        Assert.Equal(1, bus.Held); // the work has not finished, so logind is still being held back
        Assert.Equal(1, heldWhileLocking);

        letGo.Set();
        Assert.True(Wait.Until(() => bus.Held == 0));
        Assert.Equal(1, probe.Sleeps);
        string[] calls = bus.Calls;
        Assert.Equal("release", calls[^1]);
        Assert.Equal(1, calls.Count(c => c == "take"));
    }

    [Fact]
    public async Task WakingTakesTheDelayLockAgainForTheNextSleep()
    {
        var bus = new FakeLockBus();
        var probe = new Probe();
        using LinuxLockMonitor monitor = Make(bus, probe);
        await monitor.StartAsync();

        bus.RaisePrepareForSleep(true);
        Assert.True(Wait.Until(() => bus.Held == 0));
        bus.RaisePrepareForSleep(false);
        Assert.True(Wait.Until(() => bus.Held == 1));
        Assert.Equal(["take", "release", "take"], bus.Calls.Where(c => c is "take" or "release").ToArray());

        // A second wake notice, or one while the lock is held, takes nothing more.
        bus.RaisePrepareForSleep(false);
        Thread.Sleep(200);
        Assert.Equal(1, bus.Held);

        bus.RaisePrepareForSleep(true);
        Assert.True(Wait.Until(() => bus.Held == 0 && probe.Sleeps == 2));
    }

    [Fact]
    public async Task ASleepHandlerThatFailsOrIsSlowStillLetsLogindGoOn()
    {
        var bus = new FakeLockBus();
        var probe = new Probe { OnSleep = () => throw new InvalidOperationException("boom") };
        using (LinuxLockMonitor failing = Make(bus, probe))
        {
            await failing.StartAsync();
            bus.RaisePrepareForSleep(true);
            Assert.True(Wait.Until(() => bus.Held == 0));
        }

        // A handler that outlasts the wait: the lock is released at the wait, not when the handler ends.
        var slowBus = new FakeLockBus();
        var gate = new ManualResetEventSlim();
        var slow = new Probe { RunOnUi = work => Task.Run(work), OnSleep = () => gate.Wait(TimeSpan.FromSeconds(10)) };
        using LinuxLockMonitor monitor = Make(slowBus, slow, sleepWaitSeconds: 0.3);
        await monitor.StartAsync();
        slowBus.RaisePrepareForSleep(true);
        Assert.True(Wait.Until(() => slowBus.Held == 0, seconds: 5));
        Assert.False(gate.IsSet);
        gate.Set();
    }

    [Fact]
    public async Task WithoutADelayLockSleepStillLocksAndTheProblemSaysSo()
    {
        var bus = new FakeLockBus { InhibitWorks = false };
        var probe = new Probe();
        using LinuxLockMonitor monitor = Make(bus, probe);
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session && status.Sleep);
        Assert.False(status.Delay);
        Assert.Contains("sleep delay lock", status.Problem, StringComparison.Ordinal);
        Assert.Contains("idle lock still works", status.Problem, StringComparison.Ordinal);

        bus.RaisePrepareForSleep(true);
        Assert.True(Wait.Until(() => probe.Sleeps == 1));
    }

    [Fact]
    public async Task NoBusAtAllReportsEverythingAndNeverThrows()
    {
        var bus = new FakeLockBus { SystemBusWorks = false, SessionBusWorks = false };
        using LinuxLockMonitor monitor = Make(bus, new Probe());
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.False(status.Session);
        Assert.False(status.Sleep);
        Assert.False(status.Delay);
        Assert.Equal(LinuxLockMonitor.Describe(false, false, false), status.Problem);
        Assert.Contains("session locks or the computer sleeps", status.Problem, StringComparison.Ordinal);
        Assert.Contains("idle lock still works", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NoLogindStillWatchesTheScreenSavers()
    {
        var bus = new FakeLockBus { SystemBusWorks = false };
        var probe = new Probe();
        using LinuxLockMonitor monitor = Make(bus, probe);
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session);
        Assert.False(status.Sleep);
        Assert.Contains("when the computer sleeps, because", status.Problem, StringComparison.Ordinal);
        Assert.Contains("It still locks when the session locks", status.Problem, StringComparison.Ordinal);

        bus.RaiseActiveChanged(Gnome, true);
        Assert.True(Wait.Until(() => probe.Locks == 1));
    }

    [Fact]
    public async Task NoScreenSaverAndNoSessionMeansNoSessionLock()
    {
        var bus = new FakeLockBus { SessionPath = null, SessionBusWorks = false };
        using LinuxLockMonitor monitor = Make(bus, new Probe());
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.False(status.Session);
        Assert.True(status.Sleep);
        Assert.Contains("when the session locks, because", status.Problem, StringComparison.Ordinal);
        Assert.Contains("It still locks when the computer sleeps", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OneScreenSaverMissingIsNotAProblemWhileAnotherWatchWorks()
    {
        var bus = new FakeLockBus();
        bus.BrokenScreenSavers.Add(Gnome);
        using LinuxLockMonitor monitor = Make(bus, new Probe());
        LinuxLockStatus status = await monitor.StartAsync();

        Assert.True(status.Session && status.Sleep && status.Delay);
        Assert.Null(status.Problem);
    }

    [Fact]
    public async Task DisposeReleasesTheDelayLockAndStopsTheWatches()
    {
        var bus = new FakeLockBus();
        LinuxLockMonitor monitor = Make(bus, new Probe());
        await monitor.StartAsync();
        Assert.Equal(1, bus.Held);

        monitor.Dispose();

        Assert.Equal(0, bus.Held);
        Assert.True(bus.Disposed);
        Assert.Contains("unwatch-lock", bus.Calls);
        Assert.Contains("unwatch-sleep", bus.Calls);
        Assert.Equal(2, bus.Calls.Count(c => c == "unwatch-saver"));
    }

    [Fact]
    public void TheMessagesAreClosableProsePlainAndDifferent()
    {
        string?[] messages =
        [
            LinuxLockMonitor.Describe(false, true, true), LinuxLockMonitor.Describe(true, false, true),
            LinuxLockMonitor.Describe(false, false, false), LinuxLockMonitor.Describe(true, true, false),
        ];

        Assert.Null(LinuxLockMonitor.Describe(true, true, true));
        Assert.Equal(messages.Length, messages.Distinct().Count());
        foreach (string? message in messages)
        {
            Assert.NotNull(message);
            Assert.DoesNotContain('\u2014', message); // no em dash in a text the user reads
            Assert.EndsWith(".", message, StringComparison.Ordinal);
            Assert.Contains("idle lock still works", message, StringComparison.Ordinal);
        }
    }
}
