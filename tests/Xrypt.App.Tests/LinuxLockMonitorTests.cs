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
            ["connect-system", "watch-lock /org/freedesktop/login1/session/_31", "watch-sleep", "take 1", "connect-session", "watch-saver " + FreeDesktop, "watch-saver " + Gnome],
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
        Assert.Equal("release 1", calls[^1]);
        Assert.DoesNotContain("take 2", calls);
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
        Assert.Equal(["take 1", "release 1", "take 2"], DelayLocks(bus));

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

    // ------------------------------------------------------------------ a connection that ends

    /// <summary>What <see cref="LinuxLockMonitor.Follow"/> said, in order.</summary>
    private sealed class Heard
    {
        private readonly List<(LinuxLockStatus Status, bool Notice)> _all = [];

        public void Add(LinuxLockStatus status, bool notice)
        {
            lock (_all)
            {
                _all.Add((status, notice));
            }
        }

        public LinuxLockStatus[] All
        {
            get
            {
                lock (_all)
                {
                    return [.. _all.Select(h => h.Status)];
                }
            }
        }

        public int Notices
        {
            get
            {
                lock (_all)
                {
                    return _all.Count(h => h.Notice);
                }
            }
        }
    }

    /// <summary>A watch that tries again every few milliseconds and tells the user after <paramref name="noticeAfter"/>.</summary>
    private static LinuxLockMonitor MakeQuick(FakeLockBus bus, Probe probe, TimeSpan noticeAfter, TimeSpan? settled = null) =>
        new(bus, work => probe.RunOnUi(work), () => Interlocked.Increment(ref probe.Locks), () => Interlocked.Increment(ref probe.Sleeps), TimeSpan.FromSeconds(4))
        {
            Pauses = [TimeSpan.Zero, TimeSpan.FromMilliseconds(5)],
            NoticeAfter = noticeAfter,
            Settled = settled ?? TimeSpan.FromMinutes(1),
        };

    private static readonly TimeSpan Never = TimeSpan.FromHours(1), AtOnce = TimeSpan.Zero;

    /// <summary>Returns which delay locks were taken and released, in order.</summary>
    private static string[] DelayLocks(FakeLockBus bus) => bus.Calls.Where(c => c.StartsWith("take", StringComparison.Ordinal) || c.StartsWith("release", StringComparison.Ordinal)).ToArray();

    [Fact]
    public async Task ASessionBusThatEndsIsReportedAndConnectedAgain()
    {
        var bus = new FakeLockBus();
        var probe = new Probe();
        var heard = new Heard();
        using LinuxLockMonitor monitor = MakeQuick(bus, probe, Never);
        Assert.Null((await monitor.StartAsync()).Problem);
        monitor.Follow(heard.Add);

        bus.SessionBusWorks = false;
        bus.EndSession();
        Assert.True(Wait.Until(() => heard.All.Length == 1), "the end of the connection was not noticed");
        LinuxLockStatus gone = heard.All[0];
        Assert.True(gone.SessionLost && !gone.SystemLost);
        Assert.Contains("lost its connection to the session bus", gone.Problem, StringComparison.Ordinal); // what Settings shows
        Assert.True(gone.Session && gone.Sleep && gone.Delay); // logind is still followed

        bus.SessionBusWorks = true;
        Assert.True(Wait.Until(() => heard.All.Length == 2), "it did not connect again");
        Assert.Null(heard.All[1].Problem);
        bus.RaiseActiveChanged(FreeDesktop, true);
        Assert.True(Wait.Until(() => probe.Locks == 1));
        Assert.Equal(0, heard.Notices); // it was back before the user had to know
    }

    [Fact]
    public async Task ASystemBusThatEndsIsConnectedAgainWithItsDelayLock()
    {
        var bus = new FakeLockBus();
        var probe = new Probe();
        var heard = new Heard();
        using LinuxLockMonitor monitor = MakeQuick(bus, probe, Never);
        await monitor.StartAsync();
        monitor.Follow(heard.Add);

        bus.EndSystem();
        Assert.True(Wait.Until(() => heard.All.Length == 2), "it did not connect again");
        Assert.True(heard.All[0].SystemLost && heard.All[0].Session && !heard.All[0].Sleep && !heard.All[0].Delay);
        Assert.Contains("cannot lock when the computer sleeps, and may not notice that the session locks", heard.All[0].Problem, StringComparison.Ordinal);
        Assert.DoesNotContain("still locks", heard.All[0].Problem, StringComparison.Ordinal); // a screen saver service may not exist, and nothing says so
        Assert.Null(heard.All[1].Problem);

        Assert.Equal(["take 1", "take 2", "release 1"], DelayLocks(bus)); // the old one belongs to a logind that is gone, and holds nothing back
        Assert.Equal(1, bus.Held);
        bus.RaiseLock();
        Assert.True(Wait.Until(() => probe.Locks == 1));
        bus.RaisePrepareForSleep(true);
        Assert.True(Wait.Until(() => probe.Sleeps == 1 && bus.Held == 0));
        Assert.Equal("release 2", DelayLocks(bus)[^1]);
    }

    [Fact]
    public async Task ABusThatIsBackWithoutAllItHadIsNotCalledWorking()
    {
        var bus = new FakeLockBus();
        var heard = new Heard();
        using LinuxLockMonitor monitor = MakeQuick(bus, new Probe(), Never);
        await monitor.StartAsync();
        monitor.Follow(heard.Add);

        bus.SessionPath = null; // logind is not back yet
        bus.EndSystem();
        Assert.True(Wait.Until(() => bus.Calls.Count(c => c == "connect-system") > 3), "it gave up after a part");
        Assert.True(Assert.Single(heard.All).SystemLost);

        bus.SessionPath = "/org/freedesktop/login1/session/_31";
        Assert.True(Wait.Until(() => heard.All.Length == 2));
        Assert.Null(heard.All[1].Problem);
    }

    [Fact]
    public async Task ABusThatStaysGoneIsToldOnceAndBothTogetherNameTheIdleLock()
    {
        var bus = new FakeLockBus();
        var heard = new Heard();
        using LinuxLockMonitor monitor = MakeQuick(bus, new Probe(), AtOnce);
        await monitor.StartAsync();
        monitor.Follow(heard.Add);

        (bus.SystemBusWorks, bus.SessionBusWorks) = (false, false);
        bus.EndSystem();
        bus.EndSession();
        Assert.True(Wait.Until(() => heard.Notices == 2), "the user was not told");
        LinuxLockStatus last = heard.All[^1];
        Assert.False(last.Session || last.Sleep || last.Delay);
        Assert.Contains("lost its connection to D-Bus", last.Problem, StringComparison.Ordinal);
        Assert.Contains("The idle lock still works", last.Problem, StringComparison.Ordinal);

        // One that comes back and ends again at once is tried further, and not told a second time.
        bus.SessionBusWorks = true;
        Assert.True(Wait.Until(() => !heard.All[^1].SessionLost));
        bus.SessionBusWorks = false;
        int before = heard.All.Length;
        bus.EndSession();
        Assert.True(Wait.Until(() => heard.All.Length > before && heard.All[^1].SessionLost));
        bus.SessionBusWorks = true;
        Assert.True(Wait.Until(() => !heard.All[^1].SessionLost));
        Assert.Equal(2, heard.Notices);
    }

    /// <summary>A bus that comes back and ends again within the minute is announced later than the first time, but it is: the user
    /// may have closed the first notice, and nothing else says that the watch is gone.</summary>
    [Fact]
    public async Task ABusThatEndsAgainSoonAndStaysGoneIsToldAgain()
    {
        var bus = new FakeLockBus();
        var heard = new Heard();
        using LinuxLockMonitor monitor = MakeQuick(bus, new Probe(), AtOnce, settled: TimeSpan.FromSeconds(1.5));
        await monitor.StartAsync();
        monitor.Follow(heard.Add);

        bus.SessionBusWorks = false;
        bus.EndSession();
        Assert.True(Wait.Until(() => heard.Notices == 1), "the user was not told");
        bus.SessionBusWorks = true;
        Assert.True(Wait.Until(() => !heard.All[^1].SessionLost));

        bus.SessionBusWorks = false;
        bus.EndSession();
        Assert.True(Wait.Until(() => heard.Notices == 2), "the user was not told of the second end");
        Assert.True(heard.All[^1].SessionLost);
        Assert.Contains("lost its connection to the session bus", heard.All[^1].Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task WhatNeverWorkedIsNotFollowedAndNothingIsSaidAfterDispose()
    {
        var bus = new FakeLockBus { SessionBusWorks = false };
        var heard = new Heard();
        LinuxLockMonitor monitor = MakeQuick(bus, new Probe(), AtOnce);
        await monitor.StartAsync();
        monitor.Follow(heard.Add);
        monitor.Dispose();
        bus.EndSystem(); // as disposing the real bus does
        Thread.Sleep(200);
        Assert.Empty(heard.All);
        Assert.Equal(1, bus.Calls.Count(c => c == "connect-system"));
    }

    [Fact]
    public void SettingsShowWhatWorksNow()
    {
        try
        {
            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(true, true, true), notice: false);
            Assert.False(ScreenLockMonitor.Failed || ScreenLockMonitor.NothingWorks);

            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(true, true, true, SessionLost: true), notice: false);
            Assert.Contains("session bus", ScreenLockMonitor.Problem, StringComparison.Ordinal);
            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(false, false, false, SystemLost: true, SessionLost: true), notice: false);
            Assert.True(ScreenLockMonitor.Failed && ScreenLockMonitor.NothingWorks);

            ScreenLockMonitor.ReportLinux(new LinuxLockStatus(true, true, true), notice: false);
            Assert.False(ScreenLockMonitor.Failed || ScreenLockMonitor.NothingWorks);
        }
        finally
        {
            ScreenLockMonitor.Report(session: true, sleep: true, problem: null);
        }
    }

    [Fact]
    public void TheMessagesAreClosableProsePlainAndDifferent()
    {
        string?[] messages =
        [
            LinuxLockMonitor.Describe(false, true, true), LinuxLockMonitor.Describe(true, false, true),
            LinuxLockMonitor.Describe(false, false, false), LinuxLockMonitor.Describe(true, true, false),
            LinuxLockMonitor.DescribeLost(true, true, false, true), LinuxLockMonitor.DescribeLost(false, true, false, true),
            LinuxLockMonitor.DescribeLost(true, false, true, false), LinuxLockMonitor.DescribeLost(false, false, true, true),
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
