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
/// (<see cref="PipeOptions.CurrentUserOnly"/> checks the peer on every platform). The name derives from the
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
