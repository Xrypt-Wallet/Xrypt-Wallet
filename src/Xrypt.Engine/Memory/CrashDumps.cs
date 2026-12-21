using System.Runtime.InteropServices;

namespace Xrypt.Engine.Memory;

/// <summary>
/// Keeps an unlocked process out of core dumps on Linux and macOS. A crash with a wallet open would otherwise
/// hand the system's crash handler (systemd-coredump, apport) a full image of memory, seeds included, which it can
/// keep on disk for days, readable by the user. Windows Error Reporting is not covered (see SECURITY.md, Memory).
/// The process is deliberately not marked non-dumpable here on Linux (PR_SET_DUMPABLE): that leaves its /proc files to
/// root, and xdg-desktop-portal, which opens /proc/&lt;pid&gt;/root to identify a caller, then refuses it, so every
/// file dialog of the desktop fails on GNOME and KDE. Enhanced Security does it, with dialogs of the program's own
/// (<see cref="LinuxHardening"/>).
/// </summary>
public static class CrashDumps
{
    private const int RlimitCore = 4; // RLIMIT_CORE on Linux and macOS

    /// <summary>
    /// Sets the core-file limit to zero, the hard limit included, so neither this process nor the programs it starts
    /// (monero-wallet-rpc and tor inherit the limit) can raise it again. A crash handler that ignores the limit can
    /// still be handed a dump. Returns false when the call was refused; nothing throws. Call it once, at start,
    /// before anything secret is in memory.
    /// </summary>
    public static bool Suppress()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
        {
            return true;
        }

        return SetCoreLimit(0, 0);
    }

    /// <summary>Sets RLIMIT_CORE. Returns false when the call was refused or is not available.</summary>
    internal static bool SetCoreLimit(ulong soft, ulong hard)
    {
        try
        {
            var limit = new RLimit { Current = soft, Maximum = hard };
            return setrlimit(RlimitCore, ref limit) == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    /// <summary>Reads RLIMIT_CORE, or null when the call is not available.</summary>
    internal static (ulong Soft, ulong Hard)? CoreLimit()
    {
        try
        {
            return getrlimit(RlimitCore, out RLimit limit) == 0 ? (limit.Current, limit.Maximum) : null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return null;
        }
    }

    /// <summary>Mirrors struct rlimit, two 64-bit counts on 64-bit Linux and on macOS.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct RLimit
    {
        public ulong Current;
        public ulong Maximum;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int setrlimit(int resource, ref RLimit limit);

    [DllImport("libc", SetLastError = true)]
    private static extern int getrlimit(int resource, out RLimit limit);
}
