using Xrypt.App.Browser;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Memory;

namespace Xrypt.App;

/// <summary>
/// Enhanced Security on Linux: other programs of this account cannot read the memory of Xrypt or of its wallet backends
/// (<see cref="ProcessHardening"/>). It is applied once, as the program starts and before anything secret is in memory,
/// so turning it on in Settings takes effect at the next start. A program that opened this process's memory before that
/// moment keeps its access, as on Windows; only a debugger still attached can be seen (<see cref="Missing()"/>).
/// Where the process cannot be closed, or a container of the user's own account makes that worthless, no wallet opens
/// and the rest of the program goes on.
/// <para>
/// A process closed this way hides its <c>/proc</c> entry from the user's own programs, which costs two things. The
/// desktop portal says that it has file dialogs and then refuses each of them, since it reads
/// <c>/proc/&lt;pid&gt;/root</c> of the caller. The program draws them itself instead (<see cref="Program"/>). The GTK
/// dialog, the other choice, would run inside this process with whatever modules the user's GTK settings name, and any
/// program of the user can write those. And the Browser link's callers can no longer see which program listens, so a
/// relay holds the channel (<see cref="CompanionRelay"/>).
/// </para>
/// Nothing here covers the screen or the keyboard; <see cref="DisplayNote"/> says so in Settings.
/// </summary>
internal static class LinuxEnhancedSecurity
{
    /// <summary>How long the relay may take to start.</summary>
    private static readonly TimeSpan RelayLimit = TimeSpan.FromSeconds(20);

    /// <summary>Gets whether the relay did not start, so the Browser link is off for this run.</summary>
    internal static bool RelayFailed { get; private set; }

    /// <summary>Gets the process that holds the Browser link channel for this run, or null.</summary>
    internal static CompanionRelay? Relay { get; private set; }

    /// <summary>Closes this process. The caller holds the instance lock and has nothing secret in memory yet.</summary>
    internal static void Start(CompanionEndpoint endpoint)
    {
        if (endpoint.IsUsable)
        {
            Relay = AppServices.ExecutablePath is { } program
                ? CompanionRelay.StartAsync(program, [CompanionRelay.Argument], RelayLimit).GetAwaiter().GetResult()
                : null;
            RelayFailed = Relay is null;
        }

        ProcessHardening.Enable(); // after the relay has checked this process, which it could not do later
    }

    /// <summary>Returns what does not work in this run, for the notice at start.</summary>
    internal static List<string> Missing() => Missing(ProcessHardening.SelfProtected, ProcessHardening.InsideAccountNamespace,
        ProcessHardening.SelfTraced, ProcessHardening.DiagnosticsPortClosed, ProcessHardening.ChildRefused, RelayFailed);

    internal static List<string> Missing(bool closed, bool contained, bool traced, bool portClosed, bool backendOpen, bool relayFailed)
    {
        var missing = new List<string>();
        if (!closed)
        {
            // The Engine starts no wallet backend then (ProcessHardening.RefusesBackends), so the notice says how to go on.
            missing.Add(contained
                ? "Xrypt runs in a container or sandbox that does not keep programs outside it from reading its memory, so no wallet opens until you " +
                  "start Xrypt outside of it, or turn Enhanced Security off in Settings and restart Xrypt, or start it once with --no-enhanced-security"
                : "Xrypt could not make sure that other programs are kept out of its memory, so no wallet opens until you turn Enhanced Security off " +
                  "in Settings and restart Xrypt, or start it once with --no-enhanced-security");
        }

        if (traced)
        {
            missing.Add("another program was attached to Xrypt as a debugger when it started, and keeps its access");
        }

        if (!portClosed)
        {
            missing.Add("other programs may still get into Xrypt through the diagnostics port of .NET");
        }

        if (backendOpen)
        {
            missing.Add(EnhancedSecurity.BackendMemoryShortfall);
        }

        if (relayFailed)
        {
            missing.Add("the Browser link and monero: links are off until Xrypt restarts");
        }

        return missing;
    }

    /// <summary>Returns what the setting cannot do about the screen and the keyboard in this session. The window is an
    /// X11 window everywhere, in a Wayland session through XWayland.</summary>
    internal static string DisplayNote(string? sessionType, string? waylandDisplay) =>
        string.Equals(sessionType, "wayland", StringComparison.OrdinalIgnoreCase) || !string.IsNullOrEmpty(waylandDisplay)
            ? "This session uses Wayland, and Xrypt runs in it as an X11 program (XWayland). Other X11 programs can still read its window, " +
              "record what you type into it and send it keys and clicks, and any program can read its text through the accessibility service. " +
              "Enhanced Security cannot stop that."
            : "This session uses X11, where any program can read Xrypt's window, record what you type and send keys and clicks. The accessibility service shows its text to programs too. " +
              "Enhanced Security cannot stop that.";
}
