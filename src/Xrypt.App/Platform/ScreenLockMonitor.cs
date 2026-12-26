using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>Locks the wallet when the system locks the session (Win+L, a locking screen saver, a user switch) or is
/// about to sleep or hibernate, while the "Lock when the system locks or goes to sleep" setting is on (the default).
/// The backends stop and the session key is zeroed, so a locked or sleeping computer keeps the keys in memory no
/// longer than .NET does.
///
/// One surface for the three systems, and one part each: <c>ScreenLockMonitor.Windows.cs</c> (window messages and the
/// suspend registration), <see cref="LinuxLockMonitor"/> (logind and the screen savers on D-Bus) and
/// <see cref="MacLockMonitor"/> (the notification centers of Foundation and AppKit). Every part ends a sleep the same
/// way: <see cref="SystemSleeping"/> runs to completion before the part answers the system, because none of the three
/// waits for work a handler defers.</summary>
internal static partial class ScreenLockMonitor
{
    /// <summary>Raised on the UI thread when the system locks the session while the computer keeps running.</summary>
    public static event Action? SystemLocking;

    /// <summary>Raised on the UI thread when the system is about to sleep or hibernate. A handler must complete the
    /// urgent work (backends stopped, key zeroed) before it returns, because the computer sleeps right
    /// after.</summary>
    public static event Action? SystemSleeping;

    /// <summary>Raised on the UI thread when a part that finishes starting after <see cref="Attach"/> returned (Linux,
    /// which talks to D-Bus) found something that does not work, then or later. The message is the same as <see
    /// cref="Problem"/>.</summary>
    public static event Action<string>? ProblemFound;

    /// <summary>Raised on the UI thread after what works has changed, for a Settings screen that is open.</summary>
    public static event Action? Changed;

    /// <summary>Gets a message for the user about what does not work, or null. The system may refuse to report session
    /// locks, sleep, or both; the idle lock works regardless.</summary>
    public static string? Problem { get; private set; }

    /// <summary>Gets whether part of the setting does not work on this computer.</summary>
    public static bool Failed => Problem is not null;

    /// <summary>Gets whether the program has a part for this operating system at all.</summary>
    public static bool Available => OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS();

    private static bool _sessionWorks = true, _sleepWorks = true;

    /// <summary>Gets whether neither the session lock nor the sleep can be reported, in which case the setting does
    /// nothing. With one of them working the setting still applies to that event and remains usable
    /// (<see cref="Problem"/> names the missing one).</summary>
    public static bool NothingWorks => !_sessionWorks && !_sleepWorks;

    /// <summary>Starts listening once the window has a handle (on the UI thread, which is the main thread on macOS).
    /// Returns what does not work when that is already known, or null. Linux finishes later and then raises
    /// <see cref="ProblemFound"/>.</summary>
    public static string? Attach(Window window)
    {
        if (OperatingSystem.IsWindows())
        {
            return AttachWindows(window);
        }

        if (OperatingSystem.IsLinux())
        {
            AttachLinux();
            return null;
        }

        if (OperatingSystem.IsMacOS())
        {
            return AttachMac();
        }

        return null;
    }

    /// <summary>Records which of the two events the system will report and what to tell the user (internal so a check
    /// can set each result).</summary>
    internal static void Report(bool session, bool sleep, string? problem)
    {
        (_sessionWorks, _sleepWorks) = (session, sleep);
        Problem = problem;
        if (Changed is not null)
        {
            Dispatcher.UIThread.Post(() => Changed?.Invoke());
        }
    }

    // Linux: the watch lives for the whole program.
    private static LinuxLockMonitor? _linux;

    private static void AttachLinux()
    {
        var monitor = new LinuxLockMonitor(new DBusLockBus(), OnUiThread, () => SystemLocking?.Invoke(), () => SystemSleeping?.Invoke(), LinuxLockMonitor.SleepWait);
        _linux = monitor;
        _ = Task.Run(() => StartLinuxAsync(monitor)); // off the UI thread, so the bus library keeps no UI context
    }

    private static async Task StartLinuxAsync(LinuxLockMonitor monitor)
    {
        try
        {
            ReportLinux(await monitor.StartAsync().ConfigureAwait(false), notice: true);
            monitor.Follow(ReportLinux); // only now, so that the first report cannot replace a later one
        }
        catch (Exception ex)
        {
            // StartAsync does not throw; this keeps a bug in it from ending the program.
            Log.Warn("Starting the lock watch failed: " + ex.GetType().Name);
        }
    }

    /// <summary>Takes over what the Linux watch does now, so Settings shows it, and raises <see cref="ProblemFound"/> when
    /// something does not work and <paramref name="notice"/> says that the user is to hear of it.</summary>
    internal static void ReportLinux(LinuxLockStatus status, bool notice)
    {
        string? problem = status.Problem;
        Report(status.Session, status.Sleep, problem);
        if (problem is not null && notice)
        {
            Log.Warn("Linux does not report all session locks or sleep (session " + (status.Session ? "ok" : "no") + ", sleep " + (status.Sleep ? "ok" : "no") + ", sleep delay lock " + (status.Delay ? "ok" : "no") + ").");
            Dispatcher.UIThread.Post(() => ProblemFound?.Invoke(problem));
        }
    }

    private static string? AttachMac()
    {
        MacInstall result = MacLockMonitor.Install(
            () => RunOnUiThreadAndWait(() => SystemLocking?.Invoke(), MacLockMonitor.SleepWait),
            () => RunOnUiThreadAndWait(() => SystemSleeping?.Invoke(), MacLockMonitor.SleepWait),
            requireMainThread: true);
        string? problem = MacLockMonitor.Describe(result.Session, result.Sleep);
        Report(result.Session, result.Sleep, problem);
        if (problem is not null)
        {
            Log.Warn("macOS does not report session locks or sleep (session " + (result.Session ? "ok" : "no") + ", sleep " + (result.Sleep ? "ok" : "no") + ").");
        }

        return problem;
    }

    /// <summary>Runs <paramref name="work"/> on the UI thread: at once when already there, otherwise queued ahead of
    /// ordinary work.</summary>
    private static Task OnUiThread(Action work)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            try
            {
                work();
                return Task.CompletedTask;
            }
            catch (Exception ex)
            {
                return Task.FromException(ex);
            }
        }

        return Dispatcher.UIThread.InvokeAsync(work, DispatcherPriority.Send).GetTask();
    }

    /// <summary>Runs <paramref name="work"/> on the UI thread and returns when it has finished, or after
    /// <paramref name="wait"/> at most.</summary>
    private static void RunOnUiThreadAndWait(Action work, TimeSpan wait)
    {
        try
        {
            OnUiThread(work).Wait(wait);
        }
        catch (Exception ex)
        {
            Log.Warn("Locking at a system event did not finish: " + ex.GetType().Name);
        }
    }
}
