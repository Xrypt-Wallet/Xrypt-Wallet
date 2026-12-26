using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Xrypt.Engine.Logging;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Applies the memory protection of Enhanced Security, on Windows with access lists as described here and on Linux with
/// the kernel's own rule for processes that are not dumpable (<see cref="LinuxHardening"/>).
/// <para>
/// On Windows, other programs running as the same user can no longer open Xrypt or its monero-wallet-rpc to read or write their memory, create threads in them, or undo
/// the restriction; they can still see the processes and terminate them. Injection that needs no process handle
/// (window hooks, or thread handles, which keep their default access) is not covered, and a handle opened before
/// this runs keeps its access.
/// <para>
/// The process access list is replaced by one that grants the user's programs only query, wait and terminate,
/// and an OWNER RIGHTS entry removes the owner's implicit right to rewrite it. Administrators and holders of the
/// debug privilege are not affected, since nothing at user level can restrict them. The approach is comparable
/// to the memory protection in VeraCrypt.
/// </para>
/// </summary>
public static class ProcessHardening
{
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;

    private static readonly object Sync = new();
    private static readonly List<Process> TrackedChildren = new();

    public static bool IsSupported => OperatingSystem.IsWindows() || OperatingSystem.IsLinux();

    /// <summary>Gets whether <see cref="Enable"/> has been called; it stays true for the rest of the run.</summary>
    public static bool Enabled { get; internal set; }

    /// <summary>Gets whether the memory of this process is closed (false when the system refused, and on Linux also when
    /// programs outside the user namespace of this process may read it all the same, or that is not known).</summary>
    public static bool SelfProtected { get; internal set; }

    /// <summary>Gets whether this process runs in a container or sandbox that belongs to an ordinary account (Linux). The
    /// programs of that account outside it may read everything inside, closed or not.</summary>
    public static bool InsideAccountNamespace { get; internal set; }

    /// <summary>Gets whether no wallet backend may start in this run (Linux): the user asked for protection that this
    /// process does not have, and neither would the backend.</summary>
    internal static bool RefusesBackends => OperatingSystem.IsLinux() && Enabled && !SelfProtected;

    /// <summary>Gets whether a program was attached to this process as a debugger when it was closed (Linux). It keeps
    /// its access.</summary>
    public static bool SelfTraced { get; private set; }

    /// <summary>Gets whether this process started with the diagnostics port of the .NET runtime closed. Through an open
    /// one any program of the account can load a library into the process, closed or not.</summary>
    public static bool DiagnosticsPortClosed => LinuxHardening.DiagnosticsPortClosed;

    /// <summary>Starts this program again in the same process with the diagnostics port closed (Linux), unless it is
    /// closed already. Returns when there is nothing to do or the system refused. Call it first, before the program
    /// takes a lock or starts a child.</summary>
    public static void CloseDiagnosticsPort() => LinuxHardening.CloseDiagnosticsPort();

    /// <summary>Takes back the permission to trace this process that something in the start before gave to other programs
    /// (Linux). The first act of a program that started itself again with <see cref="CloseDiagnosticsPort"/>.</summary>
    public static void TakeBackTracing() => LinuxHardening.TakeBackTracing();

    /// <summary>Gets whether a wallet backend has to be started closed, which on Linux cannot be done to a running one
    /// (<see cref="Rpc.ClosedBackend"/>). Only a program that is closed itself can do so: until its exec the child
    /// shares the memory of the program, and what the program hands it goes through a pipe that others could open.</summary>
    internal static bool StartsBackendsClosed => OperatingSystem.IsLinux() && SelfProtected;

    /// <summary>Gets whether a wallet backend could not be protected during this run (Windows; on Linux such a backend is not
    /// used).</summary>
    public static bool ChildRefused { get; private set; }

    /// <summary>Raised, on the thread that started the backend, the first time one could not be protected. A
    /// backend starts after unlock, long after the start-up report, so the app needs its own word of it.</summary>
    public static event Action? ChildProtectionRefused;

    /// <summary>Returns whether this process counts as closed (Linux): the kernel <paramref name="marked"/> it so, and it is
    /// certain that its user namespace gives nobody a way around that. An owner the system does not name counts as one that
    /// does.</summary>
    internal static bool KeepsOthersOut(bool marked, NamespaceOwner owner) => marked && owner == NamespaceOwner.Root;

    /// <summary>Protects this process and every child it has started or will start. On Linux it covers this process
    /// and the backends started from then on, and is called at start only.</summary>
    public static void Enable()
    {
        if (OperatingSystem.IsLinux())
        {
            NamespaceOwner owner = LinuxHardening.OwnerOfNamespace();
            InsideAccountNamespace = owner == NamespaceOwner.Account;
            SelfProtected = KeepsOthersOut(LinuxHardening.CloseSelf(), owner);
            SelfTraced = LinuxHardening.IsTraced(Environment.ProcessId); // asked now, when nobody else can attach any more
            Enabled = true;
            if (!SelfProtected)
            {
                Log.WarnOnce("hardening-self", "Enhanced Security could not protect the memory of this process"
                    + (owner switch
                    {
                        NamespaceOwner.Account => ": it runs in a container or sandbox that belongs to an account, whose programs outside may read it.",
                        NamespaceOwner.Unknown => ": the system did not say whether it runs in a container or sandbox.",
                        _ => ".",
                    }));
            }

            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        lock (Sync)
        {
            bool isSelfDone = Protect(GetCurrentProcess());
            int error = Marshal.GetLastWin32Error();
            SelfProtected |= isSelfDone;
            Enabled = true;
            if (!isSelfDone)
            {
                Log.WarnOnce("hardening-self", $"Enhanced Security could not protect the memory of this process (Windows error {error}).");
            }

            TrackedChildren.RemoveAll(HasExited);
            foreach (Process child in TrackedChildren)
            {
                ProtectChild(child);
            }
        }
    }

    /// <summary>Registers a child that holds wallet secrets (monero-wallet-rpc). It is protected at once when
    /// Enhanced Security is on, otherwise as soon as it is turned on. Windows only (see
    /// <see cref="StartsBackendsClosed"/> for Linux).</summary>
    public static void Track(Process child)
    {
        ArgumentNullException.ThrowIfNull(child);
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        lock (Sync)
        {
            TrackedChildren.RemoveAll(HasExited);
            TrackedChildren.Add(child);
            if (Enabled)
            {
                ProtectChild(child);
            }
        }
    }

    /// <summary>Sets the restricted access list on a process for which the app holds a full handle.</summary>
    internal static bool Protect(IntPtr process)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string? user = identity.User?.Value;
        if (user is null)
        {
            return false;
        }

        // P marks the list protected (nothing inherited). SYSTEM keeps full access for the OS and security
        // software. The user's programs get 0x101001, which is SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION |
        // PROCESS_TERMINATE. OW (OWNER RIGHTS) gets READ_CONTROL alone, which takes away the owner's implicit
        // permission to rewrite the list.
        string sddl = "D:P(A;;0x1fffff;;;SY)(A;;0x101001;;;" + user + ")(A;;RC;;;OW)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr descriptor, IntPtr.Zero))
        {
            return false;
        }

        try
        {
            return SetKernelObjectSecurity(process, DACL_SECURITY_INFORMATION, descriptor);
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    /// <summary>Records that a wallet backend runs with its memory open, and tells the app the first time.</summary>
    internal static void ReportChildOpen(string reason)
    {
        Log.WarnOnce("hardening-child", "Enhanced Security could not protect the memory of the wallet backend" + reason);
        if (!ChildRefused)
        {
            ChildRefused = true;
            ChildProtectionRefused?.Invoke();
        }
    }

    internal static void ForgetChildRefusedForTesting() => ChildRefused = false;

    private static void ProtectChild(Process child)
    {
        try
        {
            if (!child.HasExited && !Protect(child.Handle))
            {
                ReportChildOpen($" (Windows error {Marshal.GetLastWin32Error()}).");
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // The child exited in the meantime.
        }
    }

    private static bool HasExited(Process p)
    {
        try
        {
            return p.HasExited;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return true;
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSdRevision, out IntPtr securityDescriptor, IntPtr securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetKernelObjectSecurity(IntPtr handle, uint securityInformation, IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}

/// <summary>
/// Decides, for Enhanced Security on Windows, which keyboard, mouse, touch and pen messages may operate the
/// window. Only input that the system attributes to a device, to itself, or to an accessibility program it trusts
/// with UIAccess (such as the on-screen keyboard) is accepted. Input injected with SendInput, or posted or sent
/// as a synthetic window message (the way hidden-VNC malware drives a window), is dropped. Messages that deliver
/// text directly (WM_CHAR, WM_UNICHAR, WM_PASTE) are checked as well through <see cref="TextCredit"/>, so another
/// program cannot type into a focused field either.
/// </summary>
public static class InputTrust
{
    public const int OriginUnavailable = 0;
    public const int OriginHardware = 1;
    public const int OriginInjected = 2;
    public const int OriginSystem = 4;

    // Messages that cause an action: key presses, button presses and releases, wheels and pointer contact.
    private static readonly HashSet<uint> ActionMessages =
    [
        0x0100, 0x0101, 0x0104, 0x0105, // WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP
        0x0201, 0x0202, 0x0203,         // WM_LBUTTONDOWN, WM_LBUTTONUP, WM_LBUTTONDBLCLK
        0x0204, 0x0205, 0x0206,         // WM_RBUTTON*
        0x0207, 0x0208, 0x0209,         // WM_MBUTTON*
        0x020A, 0x020E,                 // WM_MOUSEWHEEL, WM_MOUSEHWHEEL
        0x020B, 0x020C, 0x020D,         // WM_XBUTTON*
        0x0240,                         // WM_TOUCH
        0x0246, 0x0247, 0x024E, 0x024F, // WM_POINTERDOWN, WM_POINTERUP, WM_POINTERWHEEL, WM_POINTERHWHEEL
        0x0242, 0x0243,                 // WM_NCPOINTERDOWN, WM_NCPOINTERUP (the window toolkit reads them as the two above)
        0x00A4, 0x00A5, 0x00A6,         // WM_NCRBUTTON* (the window converts non-client presses to clicks)
        0x00A7, 0x00A8, 0x00A9,         // WM_NCMBUTTON*
        0x00AB, 0x00AC, 0x00AD,         // WM_NCXBUTTON*

        // Deliberately excluded: WM_NCLBUTTON*, because dragging by the title bar can arrive as a message the
        // window sends to itself.
    ];

    // WM_NCPOINTERUPDATE, WM_POINTERUPDATE. An update mostly moves a pointer, but a pen that presses or releases its
    // barrel button while it touches reports that in an update too, and the window toolkit makes a press or a release of
    // it. A real pen or finger has one source for all of its messages, so one whose WM_POINTERDOWN passes loses no update.
    private static readonly HashSet<uint> PointerUpdates = [0x0241, 0x0245];

    // WM_CHAR, WM_UNICHAR, WM_PASTE: text placed in the focused field without its own key press.
    private static readonly HashSet<uint> TextMessages = [0x0102, 0x0109, 0x0302];

    /// <summary>Returns whether <paramref name="message"/> is a key press, a click, a wheel or the like.</summary>
    public static bool IsAction(uint message) => ActionMessages.Contains(message);

    /// <summary>Returns whether <paramref name="message"/> updates a touch or pen pointer. It is refused like an action when
    /// it does not come from a device, but being mostly a move it says nothing about the user's own presses.</summary>
    public static bool IsPointerUpdate(uint message) => PointerUpdates.Contains(message);

    /// <summary>Returns whether the current message came from a device or the system, meaning it was not sent
    /// from another thread and its source is known to be hardware or the system. It applies to any input
    /// message, since a mouse move only shows the user is present when it is real.</summary>
    public static bool IsFromDevice(bool sentByAnotherThread, int? origin) =>
        !sentByAnotherThread && origin is OriginHardware or OriginSystem;

    /// <summary>
    /// Returns whether a message may reach the window; one that is neither an action nor a pointer update always may. <paramref name="sentByAnotherThread"/> is true for a
    /// message delivered by SendMessage from another thread (InSendMessageEx), and <paramref name="origin"/> is the
    /// origin from GetCurrentInputMessageSource, or null when that call failed. An unclear case is refused.
    /// </summary>
    public static bool IsTrusted(uint message, bool sentByAnotherThread, int? origin)
    {
        if (!IsAction(message) && !IsPointerUpdate(message))
        {
            return true;
        }

        return IsFromDevice(sentByAnotherThread, origin);
    }

    /// <summary>Returns whether <paramref name="message"/> carries text, which <see cref="TextCredit"/> decides on.</summary>
    public static bool IsText(uint message) => TextMessages.Contains(message);
}

/// <summary>
/// Decides, per window, whether a text message (WM_CHAR, WM_UNICHAR, WM_PASTE) is accepted under Enhanced
/// Security. A message sent from another thread (as WM_PASTE and a forged WM_CHAR arrive) or injected with
/// SendInput is refused, and one from a device or the system is accepted. A message whose source the system
/// cannot name (a character translated from the window's own key press, or one posted by another program) is
/// accepted only against a credit. Each device key press grants <see cref="PerKeyPress"/> credits (one character
/// or both halves of a surrogate pair, and also on the Alt release that ends an Alt+number code), each such
/// character uses one, and unused credits expire after <see cref="Lifetime"/>. An injected key press clears them.
/// Every device key-down grants credits, including keys that produce no character (Shift, Ctrl, arrows, function
/// keys), and they add up to <c>2 * PerKeyPress</c>. A program that posts characters can therefore put up to four
/// of its own into the focused field within <see cref="Lifetime"/> of the user's last key, and nothing by itself.
/// Granting credits only for keys that translate to text was not done, since asking Windows to translate a key
/// changes its dead-key state, and one credit per key would refuse a dead key followed by a space.
/// </summary>
public sealed class TextCredit
{
    public const int PerKeyPress = 2;
    private const int MaxCredits = 2 * PerKeyPress;
    private const uint WM_KEYDOWN = 0x0100, WM_KEYUP = 0x0101, WM_SYSKEYDOWN = 0x0104, WM_SYSKEYUP = 0x0105;
    private const nuint VK_MENU = 0x12;

    /// <summary>The time a credit stays valid. Characters produced by a key press follow it immediately.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(2);

    private int _credits;
    private long _grantedAt;

    /// <summary>Records a key message from a device (<paramref name="now"/> is monotonic milliseconds).</summary>
    public void KeyFromDevice(uint message, nuint virtualKey, long now)
    {
        if (message is WM_KEYDOWN or WM_SYSKEYDOWN || (message is WM_KEYUP or WM_SYSKEYUP && virtualKey == VK_MENU))
        {
            _credits = Math.Min(MaxCredits, (HasLapsed(now) ? 0 : _credits) + PerKeyPress);
            _grantedAt = now;
        }
    }

    /// <summary>Records that a key message from another program was dropped, so its translated characters get no credit.</summary>
    public void KeyInjected() => _credits = 0;

    /// <summary>Clears all credit, for when Enhanced Security is turned on again.</summary>
    public void Reset() => _credits = 0;

    /// <summary>Returns whether a text message may reach the window; a message without a known source uses a credit.</summary>
    public bool Allow(bool sentByAnotherThread, int? origin, long now)
    {
        if (sentByAnotherThread || origin is InputTrust.OriginInjected)
        {
            return false;
        }

        if (origin is InputTrust.OriginHardware or InputTrust.OriginSystem)
        {
            return true;
        }

        if (_credits <= 0 || HasLapsed(now))
        {
            _credits = 0;
            return false;
        }

        _credits--;
        return true;
    }

    private bool HasLapsed(long now) => now - _grantedAt < 0 || now - _grantedAt > (long)Lifetime.TotalMilliseconds;
}
