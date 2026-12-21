using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Browser;

/// <summary>
/// Names the channel the running app listens on for the browser link and for monero: links, which is
/// a named pipe on Windows and a Unix socket elsewhere. Only the same user can connect, and on Windows only
/// locally, because the pipe denies network logons. A client accepts only a server run by the same user
/// (<see cref="PipeOptions.CurrentUserOnly"/> checks the peer's user on every platform) from the client's own program
/// file (<see cref="CompanionClient"/>, and <see cref="PeerRunsProgram"/> on Linux and macOS). The name derives from the
/// user, the login session and the data folder, so each account, session and test profile gets its own.
/// </summary>
public sealed class CompanionEndpoint
{
    private CompanionEndpoint(string pipeName) => PipeName = pipeName;

    /// <summary>Gets the pipe name on Windows, or the full socket path elsewhere.</summary>
    public string PipeName { get; }

    /// <summary>Gets whether the channel can exist. A Unix socket path holds about 104 bytes, so a data
    /// folder nested deeper than that turns the browser link and monero: links off. The socket is never moved to the
    /// shared temp folder instead, where another account could claim the name first.</summary>
    public bool IsUsable => OperatingSystem.IsWindows() || Encoding.UTF8.GetByteCount(PipeName) <= MaxSocketPathBytes;

    private const int MaxSocketPathBytes = 100;

    /// <summary>Returns the endpoint of the app whose data folder is <paramref name="dataDirectory"/>.</summary>
    public static CompanionEndpoint ForDataDirectory(string dataDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dataDirectory));
        if (OperatingSystem.IsWindows())
        {
            string user = WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName;
            int session = Process.GetCurrentProcess().SessionId;
            string tag = Tag($"{user}|{session}|{full.ToUpperInvariant()}");
            return new CompanionEndpoint("Xrypt.Bridge." + tag);
        }

        // Linux uses the per-user runtime folder (/run/user/<uid>, private and in memory) when there is one.
        // Otherwise the socket goes in the data folder, which is mode 0700. The shared temp folder is not
        // used, since another account could claim the name there. Socket paths stay under about 100 bytes.
        string runtime = SessionSweeper.SessionRoot();
        if (OperatingSystem.IsLinux() && !string.Equals(Path.TrimEndingDirectorySeparator(runtime), Path.TrimEndingDirectorySeparator(Path.GetTempPath()), StringComparison.Ordinal))
        {
            return new CompanionEndpoint(Path.Combine(runtime, "xrypt-" + Tag(full) + ".sock"));
        }

        return new CompanionEndpoint(Path.Combine(full, "bridge.sock"));
    }

    /// <summary>
    /// Creates a listening end for the app. Set <paramref name="first"/> for the app's first instance; on
    /// Windows that fails when a pipe of the same name already exists, because another program would then
    /// be answering in Xrypt's place. Call <see cref="RemoveLeftoverSocket"/> once before the first.
    /// </summary>
    public NamedPipeServerStream CreateServer(int maxInstances, bool first = false)
    {
        if (OperatingSystem.IsWindows())
        {
            // The same access CurrentUserOnly grants (this user as owner, full control) plus a deny for
            // network logons, since the same account signing in over the network is another computer.
            PipeOptions windowsOptions = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
            return NamedPipeServerStreamAcl.Create(PipeName, PipeDirection.InOut, maxInstances, PipeTransmissionMode.Byte, windowsOptions, 0, 0, ThisUserOnLocalLogons());
        }

        var server = new NamedPipeServerStream(PipeName, PipeDirection.InOut, maxInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

        // The folder is already private; the socket is also restricted to its owner.
        try { File.SetUnixFileMode(PipeName, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return server;
    }

    [SupportedOSPlatform("windows")]
    private static PipeSecurity ThisUserOnLocalLogons()
    {
        // Owner and allowed identity are the token owner, as CurrentUserOnly sets them, because a client using
        // CurrentUserOnly compares that owner with its own.
        using WindowsIdentity me = WindowsIdentity.GetCurrent();
        SecurityIdentifier owner = me.Owner ?? me.User ?? throw new UnauthorizedAccessException("No user identity for the Browser link channel.");
        var security = new PipeSecurity();
        security.SetOwner(owner);
        security.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        return security;
    }

    /// <summary>Creates a connecting end, used by the native host and by a second launch that carries a link.</summary>
    public NamedPipeClientStream CreateClient() =>
        new(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

    /// <summary>Removes a socket file left by a crashed run (Unix only). The app calls this while it holds the
    /// single-instance lock, so no other instance can be listening. On Windows a pipe ends with its process,
    /// so there is nothing to remove.</summary>
    public void RemoveLeftoverSocket()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var info = new FileInfo(PipeName);
            if (info.Exists || info.LinkTarget is not null)
            {
                info.Delete(); // deletes a link itself and does not follow it
            }
        }
        catch (IOException)
        {
            // creating the server reports the error if the name is still taken
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static string Tag(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];

    /// <summary>
    /// Returns whether the process at the other end of a connected Unix socket runs as this user and from the program
    /// file <paramref name="expectedProgram"/>. <see cref="PipeOptions.CurrentUserOnly"/> compares the user alone, so a
    /// program of the same user that removed the socket and listened in its place, or that connected to it, passed. The
    /// peer is read from the kernel (SO_PEERCRED on Linux, LOCAL_PEERPID on macOS) and its program from
    /// /proc/&lt;pid&gt;/exe or proc_pidpath. Anything that cannot be read counts as a different program.
    /// </summary>
    [UnsupportedOSPlatform("windows")]
    public static bool PeerRunsProgram(PipeStream pipe, string? expectedProgram) => PeerRunsProgram(pipe, expectedProgram, out _);

    /// <inheritdoc cref="PeerRunsProgram(PipeStream, string?)"/>
    /// <param name="pipe">The connected pipe.</param>
    /// <param name="expectedProgram">The program file the peer has to run.</param>
    /// <param name="replaced">Set when the peer runs as this user from a program file an update replaced since it
    /// started (Linux "(deleted)") at the path of <paramref name="expectedProgram"/>. It still counts as a different
    /// program; this only says why.</param>
    [UnsupportedOSPlatform("windows")]
    public static bool PeerRunsProgram(PipeStream pipe, string? expectedProgram, out bool replaced)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        string? expected = UnixPeer.Resolve(expectedProgram);
        string? program = UnixPeer.Program(pipe.SafePipeHandle, out string? replacedProgram);
        replaced = program is null && CompanionClient.SamePath(replacedProgram, expected);
        return CompanionClient.SamePath(program, expected);
    }

    /// <summary>
    /// Returns whether the process that started this one runs from the program file <paramref name="expectedProgram"/>
    /// (Linux). The relay that holds the channel for a program closed to other programs asks this before it serves. Anything
    /// that cannot be read counts as no, a parent that has ended included.
    /// </summary>
    [SupportedOSPlatform("linux")]
    public static bool ParentRunsProgram(string? expectedProgram)
    {
        try
        {
            int? parent = BrowserParent.ParentFromStat(File.ReadAllText("/proc/self/stat"));
            return parent is { } pid
                   && CompanionClient.SamePath(UnixPeer.Resolve(UnixPeer.LinuxProgramOf(pid)), UnixPeer.Resolve(expectedProgram))
                   && BrowserParent.ParentFromStat(File.ReadAllText("/proc/self/stat")) == pid; // not a reused id
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}

/// <summary>The program on the other end of the Browser link channel runs a file that an update replaced since it
/// started (Xrypt updated while it ran, on Linux). The channel refuses it like any other program; the host tells the
/// user to restart.</summary>
public sealed class CompanionProgramReplacedException : UnauthorizedAccessException
{
    public CompanionProgramReplacedException()
        : base("The program on the other end of the Xrypt Browser link channel was updated since it started.")
    {
    }
}

/// <summary>Reads the process behind a connected Unix socket (Linux and macOS).</summary>
internal static class UnixPeer
{
    /// <summary>Returns the program file of the peer, as the system names it, or null when the peer runs as another user or
    /// anything about it cannot be read.</summary>
    [UnsupportedOSPlatform("windows")]
    internal static string? Program(Microsoft.Win32.SafeHandles.SafePipeHandle handle) => Program(handle, out _);

    /// <inheritdoc cref="Program(Microsoft.Win32.SafeHandles.SafePipeHandle)"/>
    /// <param name="handle">The connected socket.</param>
    /// <param name="replacedProgram">Set to the path the program had when the peer runs as this user from a program file
    /// replaced since it started (Linux); null otherwise.</param>
    [UnsupportedOSPlatform("windows")]
    internal static string? Program(Microsoft.Win32.SafeHandles.SafePipeHandle handle, out string? replacedProgram)
    {
        replacedProgram = null;
        bool added = false;
        try
        {
            handle.DangerousAddRef(ref added);
            int fd = (int)handle.DangerousGetHandle().ToInt64();
            if (OperatingSystem.IsLinux())
            {
                // struct ucred { pid_t pid; uid_t uid; gid_t gid; }
                int[] cred = new int[3];
                uint size = sizeof(int) * 3;
                if (getsockopt(fd, SolSocket, SoPeerCred, cred, ref size) != 0 || size != sizeof(int) * 3)
                {
                    return null;
                }

                string? program = ProgramIfSameUser(cred[0], (uint)cred[1], geteuid(), LinuxProgramOf);
                replacedProgram = program is null && cred[0] > 0 && (uint)cred[1] == geteuid() ? LinuxReplacedProgramOf(cred[0]) : null;
                return program;
            }

            if (OperatingSystem.IsMacOS())
            {
                int[] pid = new int[1];
                uint size = sizeof(int);
                if (getsockopt(fd, SolLocal, LocalPeerPid, pid, ref size) != 0 || size != sizeof(int)
                    || getpeereid(fd, out uint uid, out _) != 0)
                {
                    return null;
                }

                return ProgramIfSameUser(pid[0], uid, geteuid(), MacProgramOf);
            }

            return null;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ObjectDisposedException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
        finally
        {
            if (added)
            {
                handle.DangerousRelease();
            }
        }
    }

    /// <summary>Applies the rule to what the kernel reported: the same user, a real process, and a readable program.</summary>
    internal static string? ProgramIfSameUser(int pid, uint peerUid, uint ownUid, Func<int, string?> programOf) =>
        pid > 0 && peerUid == ownUid ? Resolve(programOf(pid)) : null;

    /// <summary>Returns the program of a Linux process from the text of its /proc/&lt;pid&gt;/exe link. A program whose file was
    /// deleted or replaced since it started reads "&lt;path&gt; (deleted)" and is not taken for the file now at that path.</summary>
    internal static string? FromProcExeLink(string? link) =>
        string.IsNullOrEmpty(link) || !Path.IsPathFullyQualified(link) || IsReplacedExeLink(link) ? null : link;

    /// <summary>Returns whether the text of a /proc/&lt;pid&gt;/exe link names a program file that was deleted or replaced
    /// since the process started, as after an update of a program still running.</summary>
    internal static bool IsReplacedExeLink(string? link) =>
        link is not null && link.StartsWith('/') && link.EndsWith(" (deleted)", StringComparison.Ordinal);

    /// <summary>Returns the path a replaced program had (the link text without " (deleted)"), or null for a program
    /// not replaced or a link that cannot be read. Never a match by itself: only the reason given to the user.</summary>
    internal static string? ReplacedProgramFromLink(string? link) => IsReplacedExeLink(link) ? link![..^" (deleted)".Length] : null;

    /// <summary>Returns the path a Linux process's program had when its file was replaced since it started, or null.</summary>
    [UnsupportedOSPlatform("windows")]
    private static string? LinuxReplacedProgramOf(int pid)
    {
        try
        {
            return ReplacedProgramFromLink(new FileInfo($"/proc/{pid}/exe").LinkTarget);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Follows a final symbolic link, as the kernel reports the target and Environment.ProcessPath may name the link.</summary>
    internal static string? Resolve(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return null;
        }

        try
        {
            return File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return path;
        }
    }

    [UnsupportedOSPlatform("windows")]
    internal static string? LinuxProgramOf(int pid)
    {
        try
        {
            return FromProcExeLink(new FileInfo($"/proc/{pid}/exe").LinkTarget);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null; // fail closed when /proc cannot be read (hidepid, another namespace)
        }
    }

    [UnsupportedOSPlatform("windows")]
    internal static string? MacProgramOf(int pid)
    {
        byte[] buffer = new byte[4096]; // PROC_PIDPATHINFO_MAXSIZE
        int length = proc_pidpath(pid, buffer, (uint)buffer.Length);
        return length > 0 ? Encoding.UTF8.GetString(buffer, 0, length) : null;
    }

    private const int SolSocket = 1;   // SOL_SOCKET on Linux
    private const int SoPeerCred = 17; // SO_PEERCRED on Linux
    private const int SolLocal = 0;    // SOL_LOCAL on macOS
    private const int LocalPeerPid = 2; // LOCAL_PEERPID on macOS

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int socket, int level, int optionName, [Out] int[] optionValue, ref uint optionLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int getpeereid(int socket, out uint uid, out uint gid);

    [DllImport("libc")]
    internal static extern uint geteuid();

    [DllImport("libproc", SetLastError = true)]
    private static extern int proc_pidpath(int pid, [Out] byte[] buffer, uint bufferSize);
}

/// <summary>Sends one request to the running app over its <see cref="CompanionEndpoint"/>.</summary>
public static class CompanionClient
{
    /// <summary>
    /// Returns the app's reply to <paramref name="request"/>, or null when no app is listening within
    /// <paramref name="connectTimeout"/>. A reply slower than <paramref name="replyTimeout"/> throws
    /// <see cref="TimeoutException"/>. On Windows the answering app may take the foreground: this process
    /// was started by the browser or shell the user is clicking in, and it passes that right to the one
    /// verified server process only.
    /// </summary>
    public static Task<byte[]?> SendAsync(CompanionEndpoint endpoint, byte[] request, TimeSpan connectTimeout, TimeSpan replyTimeout, CancellationToken ct = default) =>
        SendAsync(endpoint, request, connectTimeout, replyTimeout, Environment.ProcessPath, ct);

    internal static async Task<byte[]?> SendAsync(CompanionEndpoint endpoint, byte[] request, TimeSpan connectTimeout, TimeSpan replyTimeout, string? expectedServerPath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsUsable)
        {
            return null; // no app can listen on an unusable endpoint
        }

        await using NamedPipeClientStream client = endpoint.CreateClient();
        try
        {
            await client.ConnectAsync((int)connectTimeout.TotalMilliseconds, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return null;
        }
        catch (IOException)
        {
            return null; // no server, or one run by another user, which CurrentUserOnly refuses
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }

        if (OperatingSystem.IsWindows())
        {
            if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint server))
            {
                throw new UnauthorizedAccessException("The program on the other end of the Xrypt Browser link channel could not be identified.");
            }

            IntPtr serverProcess = OpenProcess(ProcessQueryLimitedInformation, false, server);
            if (serverProcess == IntPtr.Zero)
            {
                throw new UnauthorizedAccessException("The program on the other end of the Xrypt Browser link channel could not be opened for inspection.");
            }

            try
            {
                if (!SamePath(ImagePathOfHandle(serverProcess), expectedServerPath))
                {
                    throw new UnauthorizedAccessException("The Xrypt Browser link channel is held by a different program.");
                }

                // The handle stays open across the check and the foreground grant, so the process id cannot be reused in between.
                BackgroundStarter.AllowForeground((int)server);
            }
            finally
            {
                CloseHandle(serverProcess);
            }
        }
        else if (!CompanionEndpoint.PeerRunsProgram(client, expectedServerPath, out bool replaced))
        {
            // CurrentUserOnly checked the user only, so a program of the same user that took the socket's place got here.
            // An app whose own file an update replaced is refused too, fail closed, but the user is told to restart it.
            throw replaced
                ? new CompanionProgramReplacedException()
                : new UnauthorizedAccessException("The Xrypt Browser link channel is held by a different program.");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(replyTimeout);
        try
        {
            await CompanionWire.WriteLineAsync(client, request, timeout.Token).ConfigureAwait(false);
            return await CompanionWire.ReadLineAsync(client, CompanionProtocol.MaxReplyBytes, timeout.Token).ConfigureAwait(false)
                   ?? throw new InvalidDataException("Xrypt closed the connection before it replied.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException("Xrypt did not reply in time.");
        }
    }

    /// <summary>Returns whether two program paths name the same file as the system spells them, ignoring case
    /// on Windows. Returns false when either path is unknown.</summary>
    internal static bool SamePath(string? a, string? b)
    {
        if (string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b))
        {
            return false;
        }

        try
        {
            return string.Equals(Path.GetFullPath(a), Path.GetFullPath(b),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    /// <summary>Returns the program file behind an open process handle, or null when the query fails.</summary>
    private static string? ImagePathOfHandle(IntPtr process)
    {
        var path = new char[1024];
        uint size = (uint)path.Length;
        return QueryFullProcessImageNameW(process, 0, path, ref size) ? new string(path, 0, (int)size) : null;
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, [Out] char[] exeName, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);
}
