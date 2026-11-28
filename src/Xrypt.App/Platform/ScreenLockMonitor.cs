using System.Runtime.InteropServices;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.Engine.Logging;

namespace Xrypt.App;

/// <summary>Locks the wallet when Windows locks the session (Win+L, a locking screen saver, a user
/// switch) or is about to sleep or hibernate, while the "Lock when Windows locks or goes to sleep"
/// setting is on (the default). The backends stop and the session key is zeroed, so a locked or
/// sleeping computer keeps the keys in memory no longer than .NET does. It does nothing outside
/// Windows.
///
/// Sleep arrives through two channels, because a computer in Modern Standby may not send the window
/// the classic message: the window power message and a suspend and resume registration, which Windows
/// calls on a thread of its own. Either channel runs <see cref="SystemSleeping"/> to completion before
/// answering, because Windows does not wait for work a handler defers.</summary>
internal static class ScreenLockMonitor
{
    // Held in static fields, because the window keeps only the delegate passed to its hook list and Windows
    // keeps only a pointer.
    private static readonly Win32Properties.CustomWndProcHookCallback Hook = OnWindowMessage;
    private static readonly PowerCallback PowerHook = OnPowerEvent;
    private static IntPtr _powerRegistration;

    /// <summary>Raised on the UI thread when Windows locks the session while the computer keeps
    /// running.</summary>
    public static event Action? SystemLocking;

    /// <summary>Raised on the UI thread when Windows is about to sleep or hibernate. A handler must complete the
    /// urgent work (backends stopped, key zeroed) before it returns, because the computer sleeps right
    /// after.</summary>
    public static event Action? SystemSleeping;

    /// <summary>Gets a message for the user about what does not work, or null. Windows may refuse to report
    /// session locks, sleep, or both; the idle lock works regardless.</summary>
    public static string? Problem { get; private set; }

    /// <summary>Gets whether part of the setting does not work on this computer because Windows refused one or both
    /// registrations.</summary>
    public static bool Failed => Problem is not null;

    private static bool _sessionWorks = true, _sleepWorks = true;

    /// <summary>Gets whether Windows refused both registrations, in which case the setting does nothing. With one
    /// registration working the setting still applies to that event and remains usable (<see cref="Problem"/> names
    /// the missing one).</summary>
    public static bool NothingWorks => !_sessionWorks && !_sleepWorks;

    /// <summary>Starts listening once the window has a handle. Returns what does not work, or null.</summary>
    public static string? Attach(Window window)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        Win32Properties.AddWndProcHookCallback(window, Hook);
        bool session = Twice(() => window.TryGetPlatformHandle()?.Handle is { } hwnd && hwnd != IntPtr.Zero
            && WTSRegisterSessionNotification(hwnd, NotifyForThisSession));
        bool sleep = Twice(RegisterPower);
        Apply(session, sleep);
        if (Problem is not null)
        {
            Log.Warn("Windows does not report session locks or sleep (session " + (session ? "ok" : "no") + ", sleep " + (sleep ? "ok" : "no") + ").");
        }

        return Problem;
    }

    /// <summary>Records which registrations Windows accepted (internal so a check can set each result).</summary>
    internal static void Apply(bool session, bool sleep)
    {
        (_sessionWorks, _sleepWorks) = (session, sleep);
        Problem = Describe(session, sleep);
    }

    /// <summary>Returns the message for the user when a registration was refused, or null when both
    /// succeeded.</summary>
    internal static string? Describe(bool session, bool sleep) =>
        (session, sleep) switch
        {
            (true, true) => null,
            (false, true) => Refused("the session locks", still: "the computer sleeps"),
            (true, false) => Refused("the computer sleeps", still: "the session locks"),
            _ => "Windows refused the requests to report when the session locks or the computer sleeps, so Xrypt cannot lock at those moments. The idle lock still works, with its time set in Settings.",
        };

    private static string Refused(string what, string still) =>
        $"Windows refused the request to report when {what}, so Xrypt cannot lock at that moment. It still locks when {still}, and the idle lock still works, with its time set in Settings.";

    /// <summary>A failed registration is retried once, because the window handle can arrive slightly late.</summary>
    internal static bool Twice(Func<bool> register)
    {
        try
        {
            return register() || register();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or SEHException)
        {
            return false;
        }
    }

    private static bool RegisterPower()
    {
        if (_powerRegistration != IntPtr.Zero)
        {
            return true;
        }

        var parameters = new DeviceNotifySubscribeParameters { Callback = Marshal.GetFunctionPointerForDelegate(PowerHook), Context = IntPtr.Zero };
        return PowerRegisterSuspendResumeNotification(DeviceNotifyCallback, ref parameters, out _powerRegistration) == 0 && _powerRegistration != IntPtr.Zero;
    }

    internal static IntPtr OnWindowMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_WTSSESSION_CHANGE && wParam == WTS_SESSION_LOCK)
        {
            SystemLocking?.Invoke();
        }
        else if (msg == WM_POWERBROADCAST && wParam == PBT_APMSUSPEND)
        {
            SystemSleeping?.Invoke(); // runs on the UI thread and completes before the message is answered
        }

        return IntPtr.Zero;
    }

    /// <summary>Handles the Windows suspend and resume notice, which arrives on its own thread. The work is
    /// posted to the UI thread and awaited for slightly less than the time Windows allows a handler.</summary>
    private static uint OnPowerEvent(IntPtr context, uint type, IntPtr setting)
    {
        if (type == PowerSuspend)
        {
            try
            {
                Dispatcher.UIThread.InvokeAsync(() => SystemSleeping?.Invoke(), DispatcherPriority.Send).GetTask().Wait(TimeSpan.FromMilliseconds(1500));
            }
            catch (Exception ex)
            {
                Log.Warn("Locking before sleep did not finish: " + ex.GetType().Name);
            }
        }

        return 0;
    }

    private const uint WM_WTSSESSION_CHANGE = 0x02B1;
    private const uint WM_POWERBROADCAST = 0x0218;
    private static readonly IntPtr WTS_SESSION_LOCK = 0x7;
    internal static readonly IntPtr PBT_APMSUSPEND = 0x4;
    private const uint PowerSuspend = 0x4;
    private const uint NotifyForThisSession = 0;
    private const uint DeviceNotifyCallback = 2;

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint PowerCallback(IntPtr context, uint type, IntPtr setting);

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceNotifySubscribeParameters
    {
        public IntPtr Callback;
        public IntPtr Context;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, uint dwFlags);

    [DllImport("powrprof.dll")]
    private static extern uint PowerRegisterSuspendResumeNotification(uint flags, ref DeviceNotifySubscribeParameters recipient, out IntPtr registrationHandle);
}
