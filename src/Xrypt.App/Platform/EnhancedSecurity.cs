using System.Runtime.InteropServices;
using System.Text;
using Avalonia.Controls;
using Avalonia.Threading;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;

namespace Xrypt.App;

/// <summary>Enhanced Security (off by default, set in Settings). On Linux it protects memory only, see
/// <see cref="LinuxEnhancedSecurity"/>; the rest of this comment is about Windows.
///
/// While it is on, the window is excluded from screenshots, screen recordings, Recall and screen sharing (SetWindowDisplayAffinity).
///
/// Only key presses and clicks the system reports as coming from a device, from the system itself or from a UIAccess
/// program act on the window (<see cref="InputTrust"/>). Input that another program injects or posts, the way hidden
/// VNC malware drives a window, is dropped, and so is text placed into a field that way; typed characters pass when
/// they come from a device or follow one of its key presses. Mouse moves are not dropped, but they count toward
/// staying unlocked only when they come from a device. Moves of a pen or a finger that do not come from a device are dropped,
/// because the same message can carry a press.
///
/// The window answers no accessibility requests, so other programs can neither read its text nor press its buttons
/// through UI Automation. Other programs cannot open its memory or that of the wallet backend (<see
/// cref="ProcessHardening"/> describes what remains open). It also refuses to start on a desktop other than the
/// visible one (<see cref="OnInteractiveDesktop"/>).
///
/// None of this protects against a program able to modify the app or its files; it removes the easy routes that common
/// malware uses to watch and drive a wallet.</summary>
internal static class EnhancedSecurity
{
    public static bool IsSupported => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();

    // Held in a static field, because the window keeps only the delegate passed to its hook list.
    private static readonly Win32Properties.CustomWndProcHookCallback Hook = OnWindowMessage;
    private static Window? _window;

    /// <summary>Gets whether the window is protected right now.</summary>
    public static bool IsActive => _window is not null;

    // The result of the last Activate; Windows may refuse each part, and the user is told which.
    private static bool _captureExcluded;
    private static bool _inputFiltered;
    private static bool _hookSeen;

    /// <summary>Gets whether the message being handled came from a device (kept current by the window
    /// filter).</summary>
    private static bool _lastInputFromDevice = true;

    /// <summary>The number of characters without a source that may still pass: a few right after a device key press
    /// (see TextCredit).</summary>
    private static readonly TextCredit TextCredits = new();

    private static bool _textRefusalSaid;

    /// <summary>Raised once per activation, on the window thread, when text another program tried to place in a field
    /// was refused.</summary>
    public static event Action? TextIgnored;

    /// <summary>Gets whether input counts as user presence. While the feature is on, input not from
    /// a device does not, so a program posting mouse moves cannot keep the wallet from
    /// locking.</summary>
    public static bool IgnoresActivity => IsActive && !_lastInputFromDevice;

    // Records whether a device key press or click has arrived since activation, and how many were dropped before it.
    private static bool _deviceSeen;
    private static int _droppedBeforeDevice;

    /// <summary>Raised once, on the UI thread, when three key presses or clicks were dropped and none came from a
    /// device since activation, which may mean the keyboard or mouse of this computer is not recognized as a
    /// device.</summary>
    public static event Action? InputIgnoredRepeatedly;

    /// <summary>Raised when the first device key press or click arrives after that, meaning everything
    /// works.</summary>
    public static event Action? InputFromDevice;

    /// <summary>Applies the process-wide part at startup, before anything secret is in memory, or when the feature
    /// is switched on.</summary>
    public static void HardenProcess() => ProcessHardening.Enable();

    /// <summary>Protects <paramref name="window"/>, and the memory of this process for the rest of the
    /// run. Call it once the window has opened.</summary>
    public static void Activate(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        if (!IsSupported || _window is not null)
        {
            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            _window = window; // the process was closed as it started, and nothing about the window changes
            return;
        }

        HardenProcess();

        // Menus, lists and tooltips opened from now on are drawn inside the window and share its
        // protection.
        Program.PlatformOptions.OverlayPopups = true;

        IntPtr hwnd = window.TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
        if (hwnd != IntPtr.Zero && !SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE))
        {
            SetWindowDisplayAffinity(hwnd, WDA_MONITOR); // older Windows versions show it black in captures
        }

        _captureExcluded = hwnd != IntPtr.Zero && GetWindowDisplayAffinity(hwnd, out uint affinity) && affinity != WDA_NONE;
        if (!_captureExcluded)
        {
            Log.WarnOnce("enhanced-capture", $"Enhanced Security could not hide the window from screen captures (error {Marshal.GetLastWin32Error()}).");
        }

        Win32Properties.AddWndProcHookCallback(window, Hook);
        _window = window;
        TextCredits.Reset();
        _textRefusalSaid = false;

        // The filter proves that it is in the message path of the window: a message sent to the window must
        // pass through it.
        _hookSeen = false;
        _deviceSeen = false;
        _droppedBeforeDevice = 0;
        if (hwnd != IntPtr.Zero)
        {
            SendMessageW(hwnd, WM_NULL, IntPtr.Zero, IntPtr.Zero);
        }

        _inputFiltered = _hookSeen;
        if (!_inputFiltered)
        {
            Log.WarnOnce("enhanced-hook", "Enhanced Security could not attach its input filter to the window.");
        }

        // Anyone already holding the automation tree of the window loses it. The call is queued rather than made here,
        // because Activate can run inside an accessibility call (a screen reader pressing Save) and disconnecting
        // during that call blocks the window thread for good. The filter above already refuses new requests.
        Dispatcher.UIThread.Post(DisconnectAutomationClients, DispatcherPriority.Normal);
    }

    private static void DisconnectAutomationClients()
    {
        if (_window is null)
        {
            return;
        }

        try
        {
            UiaDisconnectAllProviders();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
        }
    }

    /// <summary>The part of <see cref="Shortfall"/> for a wallet backend whose memory could not be closed.</summary>
    public const string BackendMemoryShortfall = "other programs may still read the memory of the wallet backend";

    /// <summary>Gets a sentence for the user about what failed at activation, or null when everything
    /// worked.</summary>
    public static string? Shortfall()
    {
        if (!IsSupported || _window is null)
        {
            return null;
        }

        if (OperatingSystem.IsLinux())
        {
            return Sentence(LinuxEnhancedSecurity.Missing());
        }

        var missing = new List<string>();
        if (!_captureExcluded)
        {
            missing.Add("screenshots and screen sharing may still capture the window");
        }

        if (!_inputFiltered)
        {
            missing.Add("input faked by other programs is not filtered, and accessibility tools may still read the window");
        }

        if (!ProcessHardening.SelfProtected)
        {
            missing.Add("other programs may still read the memory of Xrypt");
        }

        if (ProcessHardening.ChildRefused)
        {
            missing.Add(BackendMemoryShortfall);
        }

        return Sentence(missing);
    }

    private static string? Sentence(List<string> missing) =>
        missing.Count == 0 ? null : string.Join("; ", missing) + ". Details are in the log.";

    /// <summary>Stops protecting the window. The memory protection remains until the app restarts.</summary>
    public static void Deactivate()
    {
        if (_window is not { } window)
        {
            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            _window = null;
            return;
        }

        IntPtr hwnd = window.TryGetPlatformHandle()?.Handle ?? IntPtr.Zero;
        if (hwnd != IntPtr.Zero)
        {
            SetWindowDisplayAffinity(hwnd, WDA_NONE);
        }

        Win32Properties.RemoveWndProcHookCallback(window, Hook);
        _window = null;
        _lastInputFromDevice = true;
        Program.PlatformOptions.OverlayPopups = false;
    }

    /// <summary>Returns whether this process runs on the desktop the user sees and types into,
    /// WinSta0\Default. Malware that controls apps out of sight (hidden VNC) starts them on a desktop
    /// of its own. <paramref name="where"/> names the current desktop. Anything unreadable counts as
    /// no.</summary>
    public static bool OnInteractiveDesktop(out string where)
    {
        where = string.Empty;
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        string station = ObjectName(GetProcessWindowStation());
        string desktop = ObjectName(GetThreadDesktop(GetCurrentThreadId()));
        where = station + "\\" + desktop;
        return station.Equals("WinSta0", StringComparison.OrdinalIgnoreCase) && desktop.Equals("Default", StringComparison.OrdinalIgnoreCase);
    }

    private static IntPtr OnWindowMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_GETOBJECT)
        {
            handled = true; // no accessibility tree, so only the frame-only system default is available
            return IntPtr.Zero;
        }

        if (msg == WM_NULL)
        {
            _hookSeen = true;
            return IntPtr.Zero;
        }

        if (InputTrust.IsText(msg))
        {
            // Typed or pasted text is refused unless it came from a device or follows one of its key
            // presses.
            bool textSent = InSendMessageEx(IntPtr.Zero) != ISMEX_NOSEND;
            int? textOrigin = GetCurrentInputMessageSource(out INPUT_MESSAGE_SOURCE textSource) ? textSource.originId : null;
            if (!TextCredits.Allow(textSent, textOrigin, Environment.TickCount64))
            {
                handled = true;
                Log.WarnOnce("enhanced-text", "Enhanced Security ignored text that did not come from a keyboard.");
                if (!_textRefusalSaid)
                {
                    _textRefusalSaid = true;
                    TextIgnored?.Invoke(); // reported once on screen, closable
                }
            }

            return IntPtr.Zero;
        }

        if (!InputTrust.IsAction(msg) && !IsActivitySignal(msg))
        {
            return IntPtr.Zero;
        }

        bool sent = InSendMessageEx(IntPtr.Zero) != ISMEX_NOSEND;
        int? origin = GetCurrentInputMessageSource(out INPUT_MESSAGE_SOURCE source) ? source.originId : null;
        handled = Drops(msg, (nuint)(ulong)wParam, sent, origin);
        return IntPtr.Zero;
    }

    /// <summary>Decides on an action or an activity signal by its source and returns whether the window does not get it.</summary>
    internal static bool Drops(uint msg, nuint key, bool sent, int? origin)
    {
        _lastInputFromDevice = InputTrust.IsFromDevice(sent, origin);
        if (!InputTrust.IsAction(msg))
        {
            return !InputTrust.IsTrusted(msg, sent, origin); // a pointer update can carry a press; any other move passes
        }

        if (InputTrust.IsTrusted(msg, sent, origin))
        {
            TextCredits.KeyFromDevice(msg, key, Environment.TickCount64); // the characters it produces may follow

            if (!_deviceSeen)
            {
                _deviceSeen = true;
                if (_droppedBeforeDevice >= 3)
                {
                    InputFromDevice?.Invoke();
                }
            }

            return false;
        }

        if (msg is WM_KEYDOWN or WM_KEYUP or WM_SYSKEYDOWN or WM_SYSKEYUP)
        {
            TextCredits.KeyInjected(); // an injected key press is also translated into characters, and none of them pass
        }

        if (!_deviceSeen && ++_droppedBeforeDevice == 3)
        {
            InputIgnoredRepeatedly?.Invoke(); // the user may be locked out, so explain how to get back in
        }

        Log.WarnOnce("enhanced-input", "Enhanced Security ignored input that did not come from a keyboard, mouse, touchscreen or pen.");
        return true;
    }

    /// <summary>Handles messages that signal pointer presence (a move, a hovering pen). They are checked for a device
    /// source, because they keep the wallet from locking, and all but a pointer update (<see
    /// cref="InputTrust.IsPointerUpdate"/>) pass whatever their source.</summary>
    internal static bool IsActivitySignal(uint msg) =>
        msg is WM_MOUSEMOVE or WM_NCMOUSEMOVE or WM_NCPOINTERUPDATE or WM_POINTERUPDATE or WM_POINTERENTER or WM_POINTERLEAVE;

    private static string ObjectName(IntPtr handle)
    {
        if (handle == IntPtr.Zero)
        {
            return string.Empty;
        }

        byte[] buffer = new byte[512];
        return GetUserObjectInformationW(handle, UOI_NAME, buffer, buffer.Length, out int needed) && needed >= 2
            ? Encoding.Unicode.GetString(buffer, 0, Math.Min(needed, buffer.Length)).TrimEnd('\0')
            : string.Empty;
    }

    private const uint WDA_NONE = 0x00;
    private const uint WDA_MONITOR = 0x01;
    private const uint WDA_EXCLUDEFROMCAPTURE = 0x11;
    private const uint WM_GETOBJECT = 0x003D;
    private const uint WM_NULL = 0x0000;
    private const uint WM_MOUSEMOVE = 0x0200;
    private const uint WM_KEYDOWN = 0x0100;
    private const uint WM_KEYUP = 0x0101;
    private const uint WM_SYSKEYDOWN = 0x0104;
    private const uint WM_SYSKEYUP = 0x0105;
    private const uint WM_NCMOUSEMOVE = 0x00A0;
    private const uint WM_NCPOINTERUPDATE = 0x0241;
    private const uint WM_POINTERUPDATE = 0x0245;
    private const uint WM_POINTERENTER = 0x0249;
    private const uint WM_POINTERLEAVE = 0x024A;
    private const uint ISMEX_NOSEND = 0;
    private const int UOI_NAME = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT_MESSAGE_SOURCE
    {
        public int deviceType;
        public int originId;
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint affinity);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint affinity);

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCurrentInputMessageSource(out INPUT_MESSAGE_SOURCE source);

    [DllImport("user32.dll")]
    private static extern uint InSendMessageEx(IntPtr reserved);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetProcessWindowStation();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetThreadDesktop(uint threadId);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetUserObjectInformationW(IntPtr handle, int index, [Out] byte[] info, int length, out int needed);

    // Not a known system DLL, so it is loaded from System32 only and never from the app folder.
    [DllImport("UIAutomationCore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int UiaDisconnectAllProviders();
}
