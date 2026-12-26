using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>What the Linux lock watch needs of D-Bus, so the watch can be tested with a bus that is not there.
/// <see cref="DBusLockBus"/> is the real one. Every method throws when it cannot do its part; the watch catches
/// that and says which part does not work.</summary>
internal interface ILockBus : IDisposable
{
    /// <summary>Connects to the system bus, where logind lives, in place of a connection made before. The task it returns
    /// completes when the connection ends, and nothing watched over it is reported from then on.</summary>
    Task<Task> ConnectSystemAsync();

    /// <summary>Connects to the session bus, where the screen savers live, in the same way.</summary>
    Task<Task> ConnectSessionAsync();

    /// <summary>Returns the logind object path of the session this program runs in, or null when logind does not know
    /// it (a program started outside any login session).</summary>
    Task<string?> FindSessionAsync();

    /// <summary>Calls <paramref name="onLock"/> for each <c>Lock</c> signal of the session at <paramref name="sessionPath"/>
    /// (<c>org.freedesktop.login1.Session</c>). Disposing the result stops the watch.</summary>
    Task<IDisposable> WatchSessionLockAsync(string sessionPath, Action onLock);

    /// <summary>Calls <paramref name="onPrepareForSleep"/> with the argument of each <c>PrepareForSleep</c> signal of
    /// <c>org.freedesktop.login1.Manager</c>: true before the computer sleeps, false after it woke.</summary>
    Task<IDisposable> WatchSleepAsync(Action<bool> onPrepareForSleep);

    /// <summary>Takes a delay inhibitor lock for sleep: <c>Inhibit("sleep", "Xrypt", "Lock the wallet before sleep",
    /// "delay")</c>. logind holds the sleep back (up to its <c>InhibitDelayMaxSec</c>) while the lock is held.
    /// Disposing the result releases it.</summary>
    Task<IDisposable> TakeSleepDelayAsync();

    /// <summary>Calls <paramref name="onActiveChanged"/> with the argument of each <c>ActiveChanged</c> signal of a
    /// screen saver service on the session bus, <paramref name="interfaceName"/> being
    /// <c>org.freedesktop.ScreenSaver</c> or <c>org.gnome.ScreenSaver</c>.</summary>
    Task<IDisposable> WatchScreenSaverAsync(string interfaceName, Action<bool> onActiveChanged);
}

/// <summary>What the Linux watch does now.</summary>
/// <param name="Session">Whether a session lock or a screen saver can be reported.</param>
/// <param name="Sleep">Whether the sleep notice of logind can be reported.</param>
/// <param name="Delay">Whether the delay inhibitor lock is held, which keeps logind waiting for the lock.</param>
/// <param name="SystemLost">Whether the connection to the system bus worked, has ended and is not back yet.</param>
/// <param name="SessionLost">The same for the session bus.</param>
internal readonly record struct LinuxLockStatus(bool Session, bool Sleep, bool Delay, bool SystemLost = false, bool SessionLost = false)
{
    /// <summary>Gets the message for the user about what does not work, or null when everything does.</summary>
    public string? Problem => SystemLost || SessionLost
        ? LinuxLockMonitor.DescribeLost(Session, Sleep, SystemLost, SessionLost)
        : LinuxLockMonitor.Describe(Session, Sleep, Delay);
}

/// <summary>The Linux part of <see cref="ScreenLockMonitor"/>: locks the wallet when this login session locks and
/// before the computer sleeps.
///
/// A session lock comes from logind (the <c>Lock</c> signal of this session, sent by <c>loginctl lock-session</c> and
/// by lockers that follow it) and from the screen savers on the session bus (<c>ActiveChanged(true)</c> of
/// <c>org.freedesktop.ScreenSaver</c> and <c>org.gnome.ScreenSaver</c>, because desktops lock differently and logind's
/// signal is not sent by every locker). A screen saver that only blanks counts: the owner chose that a blanked screen
/// locks the wallet.
///
/// Sleep comes from the <c>PrepareForSleep(true)</c> signal of logind. A delay inhibitor lock, taken at start, makes
/// logind wait after that signal until the lock is released (up to <c>InhibitDelayMaxSec</c>, 5 seconds by default).
/// The watch locks first and releases the inhibitor lock only afterwards, and takes it again on
/// <c>PrepareForSleep(false)</c>, which is the rule of the Windows part too: the key is zeroed before the system is
/// told it may go on.
///
/// A connection to a bus can end while the program runs (the bus restarts, for example), and with it everything watched
/// over it. <see cref="Follow"/> notices that, connects again and says what does not work meanwhile. A signal sent while
/// there is no connection is missed.</summary>
internal sealed class LinuxLockMonitor : IDisposable
{
    /// <summary>The longest the sleep handler is waited for: less than the 5 seconds logind allows a delay lock.</summary>
    internal static readonly TimeSpan SleepWait = TimeSpan.FromSeconds(4);

    /// <summary>The screen saver interfaces watched, with their usual services on the session bus.</summary>
    internal static readonly string[] ScreenSavers = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];

    /// <summary>The pauses before each new try to connect after a connection ended; the last one repeats. They start over
    /// once a connection has lasted for <see cref="Settled"/>, so one that keeps ending is not tried without a pause.</summary>
    internal TimeSpan[] Pauses { get; init; } = [TimeSpan.Zero, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(30)];

    /// <summary>How long a connection may be gone before the user is told.</summary>
    internal TimeSpan NoticeAfter { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>How long a connection has to last to count as back for good, and how long the user is not told again when one
    /// that was announced comes back and ends before that.</summary>
    internal TimeSpan Settled { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>The parts of the watch, each on one of the two connections.</summary>
    [Flags]
    private enum Part
    {
        None = 0,
        Lock = 1,
        Sleep = 2,
        Delay = 4,
        Savers = 8,
    }

    /// <summary>One bus connection and what is watched over it.</summary>
    private sealed class Link(string name, Func<Link, Task<Part>> setUp)
    {
        public string Name => name;
        public readonly List<IDisposable> Watches = [];

        /// <summary>The parts that worked at the start.</summary>
        public Part Works;

        /// <summary>Whether they stopped working and are not all back.</summary>
        public volatile bool Lost;

        /// <summary>Completes when the connection ends.</summary>
        public Task Ended = Task.CompletedTask;

        public Task<Part> SetUpAsync() => setUp(this);
    }

    private readonly ILockBus _bus;
    private readonly Func<Action, Task> _onUiThread;
    private readonly Action _locking, _sleeping;
    private readonly TimeSpan _sleepWait;
    private readonly object _gate = new(), _telling = new();
    private readonly Link _system, _session;
    private readonly CancellationTokenSource _stop = new();
    private IDisposable? _delay;
    private bool _disposed;

    /// <summary>Creates the watch; <see cref="StartAsync"/> starts it.</summary>
    /// <param name="bus">The D-Bus connections.</param>
    /// <param name="onUiThread">Runs a job on the UI thread and returns when it is done.</param>
    /// <param name="locking">Locks the wallet because the session locked (runs on the UI thread).</param>
    /// <param name="sleeping">Does the urgent work before sleep: backends stopped, key zeroed (runs on the UI thread).</param>
    /// <param name="sleepWait">How long to wait for <paramref name="sleeping"/> before letting logind go on.</param>
    public LinuxLockMonitor(ILockBus bus, Func<Action, Task> onUiThread, Action locking, Action sleeping, TimeSpan sleepWait)
    {
        _bus = bus;
        _onUiThread = onUiThread;
        _locking = locking;
        _sleeping = sleeping;
        _sleepWait = sleepWait;
        _system = new Link("system bus", SetUpSystemAsync);
        _session = new Link("session bus", SetUpSessionAsync);
    }

    /// <summary>Connects and subscribes. Never throws: a part that cannot be set up is left out of the result, which
    /// <see cref="LinuxLockStatus.Problem"/> turns into a message.</summary>
    public async Task<LinuxLockStatus> StartAsync()
    {
        _system.Works = await _system.SetUpAsync().ConfigureAwait(false);
        _session.Works = await _session.SetUpAsync().ConfigureAwait(false);
        return Status();
    }

    /// <summary>Keeps up what <see cref="StartAsync"/> set up, for as long as this object lives: when a connection ends, it
    /// connects again until everything that worked over it works again. <paramref name="changed"/> hears each change of the
    /// status, in order, with true when the user is to be told: a connection stays gone for <see cref="NoticeAfter"/>, or for
    /// <see cref="Settled"/> when that was said a moment ago.</summary>
    public void Follow(Action<LinuxLockStatus, bool> changed)
    {
        foreach (Link link in (Link[])[_system, _session])
        {
            if (link.Works != Part.None)
            {
                _ = KeepUpAsync(link, changed);
            }
        }
    }

    private async Task KeepUpAsync(Link link, Action<LinuxLockStatus, bool> changed)
    {
        int tries = 0;
        bool told = false;
        while (true)
        {
            long since = Environment.TickCount64;
            await link.Ended.ConfigureAwait(ConfigureAwaitOptions.ForceYielding | ConfigureAwaitOptions.SuppressThrowing); // off the thread of the bus library
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            if (Environment.TickCount64 - since > Settled.TotalMilliseconds)
            {
                (tries, told) = (0, false);
            }

            Log.Warn("The connection of the lock watch to the " + link.Name + " ended. Connecting again.");
            Tell(link, lost: true, changed, notice: false);

            Task<int> back = RestoreAsync(link, tries);
            if (await Task.WhenAny(back, Task.Delay(told ? Settled : NoticeAfter, _stop.Token)).ConfigureAwait(false) != back)
            {
                told = true;
                Tell(link, lost: true, changed, notice: true);
            }

            tries = await back.ConfigureAwait(false);
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            Log.Info("The lock watch is connected to the " + link.Name + " again.");
            Tell(link, lost: false, changed, notice: false);
        }
    }

    /// <summary>Connects again until everything that worked at the start works again, and returns the number of tries so far.
    /// A try that brings back only a part keeps that part until the next one.</summary>
    private async Task<int> RestoreAsync(Link link, int tries)
    {
        while (!_stop.IsCancellationRequested)
        {
            await Task.Delay(Pauses[Math.Min(tries++, Pauses.Length - 1)], _stop.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            List<IDisposable> old;
            lock (_gate)
            {
                old = [.. link.Watches];
                link.Watches.Clear();
            }

            old.ForEach(DisposeQuietly);
            if (!_stop.IsCancellationRequested && (await link.SetUpAsync().ConfigureAwait(false) & link.Works) == link.Works)
            {
                break;
            }
        }

        return tries;
    }

    private void Tell(Link link, bool lost, Action<LinuxLockStatus, bool> changed, bool notice)
    {
        lock (_telling)
        {
            link.Lost = lost;
            if (_stop.IsCancellationRequested)
            {
                return;
            }

            try
            {
                changed(Status(), notice);
            }
            catch (Exception ex)
            {
                Log.Warn("Reporting the lock watch failed: " + ex.GetType().Name); // it goes on watching
            }
        }
    }

    private LinuxLockStatus Status()
    {
        Part now = (_system.Lost ? Part.None : _system.Works) | (_session.Lost ? Part.None : _session.Works);
        return new LinuxLockStatus((now & (Part.Lock | Part.Savers)) != 0, (now & Part.Sleep) != 0, (now & Part.Delay) != 0, _system.Lost, _session.Lost);
    }

    private async Task<Part> SetUpSystemAsync(Link link)
    {
        Part works = Part.None;
        if (await Attempt("connecting to the system bus", async () => link.Ended = await _bus.ConnectSystemAsync().ConfigureAwait(false)).ConfigureAwait(false))
        {
            string? sessionPath = null;
            await Attempt("finding this session in logind", async () => sessionPath = await _bus.FindSessionAsync().ConfigureAwait(false)).ConfigureAwait(false);
            if (sessionPath is not null
                && await Attempt("watching the session lock", async () => Keep(link, await _bus.WatchSessionLockAsync(sessionPath, OnLock).ConfigureAwait(false))).ConfigureAwait(false))
            {
                works |= Part.Lock;
            }

            if (await Attempt("watching sleep", async () => Keep(link, await _bus.WatchSleepAsync(OnPrepareForSleep).ConfigureAwait(false))).ConfigureAwait(false))
            {
                works |= Part.Sleep | (await TakeDelayAsync().ConfigureAwait(false) ? Part.Delay : Part.None);
            }
        }

        return works;
    }

    private async Task<Part> SetUpSessionAsync(Link link)
    {
        Part works = Part.None;
        if (await Attempt("connecting to the session bus", async () => link.Ended = await _bus.ConnectSessionAsync().ConfigureAwait(false)).ConfigureAwait(false))
        {
            foreach (string name in ScreenSavers)
            {
                if (await Attempt("watching " + name, async () => Keep(link, await _bus.WatchScreenSaverAsync(name, OnScreenSaver).ConfigureAwait(false))).ConfigureAwait(false))
                {
                    works |= Part.Savers;
                }
            }
        }

        return works;
    }

    /// <summary>Returns the message for the user about what does not work, or null when everything does.</summary>
    internal static string? Describe(bool session, bool sleep, bool delay) =>
        (session, sleep, delay) switch
        {
            (true, true, true) => null,
            (true, true, false) => "Xrypt could not take a sleep delay lock from logind, so the computer may go to sleep before the wallet has finished locking. It still tries to lock when the computer sleeps, and the idle lock still works, with its time set in Settings.",
            (false, true, _) => Refused("the session locks", "the system bus or the screen saver services did not report this session", still: "the computer sleeps"),
            (true, false, _) => Refused("the computer sleeps", "logind did not accept the request for its sleep notice", still: "the session locks"),
            _ => "Xrypt could not reach logind or a screen saver service over D-Bus, so it cannot lock when the session locks or the computer sleeps. The idle lock still works, with its time set in Settings.",
        };

    /// <summary>Returns the message for the user while a connection that worked is gone. It also holds once the connection is
    /// back, because it may still be on the screen then.</summary>
    internal static string DescribeLost(bool session, bool sleep, bool systemLost, bool sessionLost)
    {
        string bus = systemLost && sessionLost ? "D-Bus" : systemLost ? "the system bus" : "the session bus";
        (string cannot, string still) = (session, sleep) switch
        {
            (false, false) => ("it cannot lock when the session locks or the computer sleeps", "The"),
            (false, true) => ("it cannot lock when the session locks", "It still locks when the computer sleeps, and the"),
            (true, false) => ("it cannot lock when the computer sleeps, and may not notice that the session locks", "The"), // whether a screen saver service is there is not known
            (true, true) => ("it may not notice that the session locks", "It still locks when the computer sleeps, and the"),
        };
        return $"Xrypt lost its connection to {bus} and keeps trying to restore it. Until then {cannot}. {still} idle lock still works, with its time set in Settings.";
    }

    private static string Refused(string what, string why, string still) =>
        $"Xrypt cannot lock when {what}, because {why}. It still locks when {still}, and the idle lock still works, with its time set in Settings.";

    /// <summary>Releases the inhibitor lock and stops every watch.</summary>
    public void Dispose()
    {
        List<IDisposable> all;
        lock (_gate)
        {
            _disposed = true;
            all = [.. _system.Watches, .. _session.Watches];
            _system.Watches.Clear();
            _session.Watches.Clear();
            if (_delay is not null)
            {
                all.Add(_delay);
                _delay = null;
            }
        }

        _stop.Cancel();
        all.ForEach(DisposeQuietly);
        _bus.Dispose();
    }

    private void OnLock() => _ = LockAsync();

    private void OnScreenSaver(bool active)
    {
        if (active)
        {
            _ = LockAsync();
        }
    }

    private async Task LockAsync()
    {
        try
        {
            await _onUiThread(_locking).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Log.Warn("Locking when the session locked did not finish: " + ex.GetType().Name);
        }
    }

    private void OnPrepareForSleep(bool sleeping) => _ = sleeping ? SleepAsync() : ResumeAsync();

    /// <summary>The computer is about to sleep: finishes the urgent work, and only then lets logind go on by releasing
    /// the inhibitor lock. The release also happens when the work failed or took too long, because logind stops
    /// waiting after <c>InhibitDelayMaxSec</c> anyway.</summary>
    private async Task SleepAsync()
    {
        try
        {
            Task work = _onUiThread(_sleeping);
            Task first = await Task.WhenAny(work, Task.Delay(_sleepWait)).ConfigureAwait(false);
            if (first == work)
            {
                await work.ConfigureAwait(false);
            }
            else
            {
                Log.Warn("Locking before sleep was not finished in time; logind was let go on.");
            }
        }
        catch (Exception ex)
        {
            Log.Warn("Locking before sleep did not finish: " + ex.GetType().Name);
        }
        finally
        {
            ReleaseDelay();
        }
    }

    /// <summary>The computer woke: takes the inhibitor lock again for the next sleep.</summary>
    private async Task ResumeAsync()
    {
        bool held;
        lock (_gate)
        {
            held = _delay is not null || _disposed;
        }

        if (!held)
        {
            await TakeDelayAsync().ConfigureAwait(false);
        }
    }

    private async Task<bool> TakeDelayAsync()
    {
        IDisposable? taken = null;
        await Attempt("taking the sleep delay lock", async () => taken = await _bus.TakeSleepDelayAsync().ConfigureAwait(false)).ConfigureAwait(false);
        if (taken is null)
        {
            return false;
        }

        // One held from before may belong to a logind that is gone, so the new one takes its place.
        IDisposable? spare;
        bool held;
        lock (_gate)
        {
            held = !_disposed;
            (spare, _delay) = held ? (_delay, taken) : (taken, _delay);
        }

        if (spare is not null)
        {
            DisposeQuietly(spare);
        }

        return held;
    }

    private void ReleaseDelay()
    {
        IDisposable? held;
        lock (_gate)
        {
            held = _delay;
            _delay = null;
        }

        if (held is not null)
        {
            DisposeQuietly(held);
        }
    }

    private bool Keep(Link link, IDisposable watch)
    {
        lock (_gate)
        {
            if (!_disposed)
            {
                link.Watches.Add(watch);
                return true;
            }
        }

        DisposeQuietly(watch);
        return false;
    }

    private static async Task<bool> Attempt(string what, Func<Task> step)
    {
        try
        {
            await step().ConfigureAwait(false);
            return true;
        }
        catch (Exception ex)
        {
            // The exception type only: a D-Bus error text can carry names from the system. Once, because a connection that
            // stays gone is tried again and again.
            Log.WarnOnce("lock-watch-" + what, "The lock watch failed while " + what + ": " + ex.GetType().Name);
            return false;
        }
    }

    private static void DisposeQuietly(IDisposable item)
    {
        try
        {
            item.Dispose();
        }
        catch (Exception ex)
        {
            Log.Warn("Releasing a lock watch failed: " + ex.GetType().Name);
        }
    }
}
