using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>What the Linux lock watch needs of D-Bus, so the watch can be tested with a bus that is not there.
/// <see cref="DBusLockBus"/> is the real one. Every method throws when it cannot do its part; the watch catches
/// that and says which part does not work.</summary>
internal interface ILockBus : IDisposable
{
    /// <summary>Connects to the system bus, where logind lives.</summary>
    Task ConnectSystemAsync();

    /// <summary>Connects to the session bus, where the screen savers live.</summary>
    Task ConnectSessionAsync();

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

/// <summary>What the Linux watch could set up.</summary>
/// <param name="Session">Whether a session lock or a screen saver can be reported.</param>
/// <param name="Sleep">Whether the sleep notice of logind can be reported.</param>
/// <param name="Delay">Whether the delay inhibitor lock is held, which keeps logind waiting for the lock.</param>
internal readonly record struct LinuxLockStatus(bool Session, bool Sleep, bool Delay)
{
    /// <summary>Gets the message for the user about what does not work, or null when everything does.</summary>
    public string? Problem => LinuxLockMonitor.Describe(Session, Sleep, Delay);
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
/// told it may go on.</summary>
internal sealed class LinuxLockMonitor : IDisposable
{
    /// <summary>The longest the sleep handler is waited for: less than the 5 seconds logind allows a delay lock.</summary>
    internal static readonly TimeSpan SleepWait = TimeSpan.FromSeconds(4);

    /// <summary>The screen saver interfaces watched, with their usual services on the session bus.</summary>
    internal static readonly string[] ScreenSavers = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];

    private readonly ILockBus _bus;
    private readonly Func<Action, Task> _onUiThread;
    private readonly Action _locking, _sleeping;
    private readonly TimeSpan _sleepWait;
    private readonly object _gate = new();
    private readonly List<IDisposable> _watches = [];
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
    }

    /// <summary>Connects and subscribes. Never throws: a part that cannot be set up is left out of the result, which
    /// <see cref="LinuxLockStatus.Problem"/> turns into a message.</summary>
    public async Task<LinuxLockStatus> StartAsync()
    {
        bool session = false, sleep = false, delay = false;
        if (await Attempt("connecting to the system bus", _bus.ConnectSystemAsync).ConfigureAwait(false))
        {
            string? sessionPath = null;
            await Attempt("finding this session in logind", async () => sessionPath = await _bus.FindSessionAsync().ConfigureAwait(false)).ConfigureAwait(false);
            if (sessionPath is not null)
            {
                session = await Attempt("watching the session lock", async () => Keep(await _bus.WatchSessionLockAsync(sessionPath, OnLock).ConfigureAwait(false))).ConfigureAwait(false);
            }

            sleep = await Attempt("watching sleep", async () => Keep(await _bus.WatchSleepAsync(OnPrepareForSleep).ConfigureAwait(false))).ConfigureAwait(false);
            if (sleep)
            {
                delay = await TakeDelayAsync().ConfigureAwait(false);
            }
        }

        if (await Attempt("connecting to the session bus", _bus.ConnectSessionAsync).ConfigureAwait(false))
        {
            foreach (string name in ScreenSavers)
            {
                session |= await Attempt("watching " + name, async () => Keep(await _bus.WatchScreenSaverAsync(name, OnScreenSaver).ConfigureAwait(false))).ConfigureAwait(false);
            }
        }

        return new LinuxLockStatus(session, sleep, delay);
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

    private static string Refused(string what, string why, string still) =>
        $"Xrypt cannot lock when {what}, because {why}. It still locks when {still}, and the idle lock still works, with its time set in Settings.";

    /// <summary>Releases the inhibitor lock and stops every watch.</summary>
    public void Dispose()
    {
        List<IDisposable> all;
        lock (_gate)
        {
            _disposed = true;
            all = [.. _watches];
            _watches.Clear();
            if (_delay is not null)
            {
                all.Add(_delay);
                _delay = null;
            }
        }

        foreach (IDisposable item in all)
        {
            DisposeQuietly(item);
        }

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
        bool ok = await Attempt("taking the sleep delay lock", async () => taken = await _bus.TakeSleepDelayAsync().ConfigureAwait(false)).ConfigureAwait(false);
        if (taken is null)
        {
            return false;
        }

        lock (_gate)
        {
            if (!_disposed && _delay is null)
            {
                _delay = taken;
                return ok;
            }
        }

        DisposeQuietly(taken); // disposed meanwhile, or one is held already
        return ok && !_disposed;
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

    private bool Keep(IDisposable watch)
    {
        lock (_gate)
        {
            if (!_disposed)
            {
                _watches.Add(watch);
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
            // The exception type only: a D-Bus error text can carry names from the system.
            Log.Warn("The lock watch failed while " + what + ": " + ex.GetType().Name);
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
