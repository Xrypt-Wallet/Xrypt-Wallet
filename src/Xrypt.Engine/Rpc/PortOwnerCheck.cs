using System.Globalization;
using System.Runtime.InteropServices;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Confirms that the process listening on 127.0.0.1:<c>port</c> is process <c>pid</c> before a seed is sent to that
/// port. The wallet-rpc child receives its port on the command line, which other local users can read
/// (/proc/&lt;pid&gt;/cmdline). A process that binds the port first makes the child fail to bind and then answers the
/// requests itself. Digest authentication does not prevent this, because it authenticates only the client (monero
/// sends no rspauth), so the socket owner is checked instead.
/// </summary>
internal static class PortOwnerCheck
{
    /// <summary>Gets whether ownership can be checked on this platform. Where it cannot (any other system) the check
    /// returns null and <see cref="IsTrusted"/> treats that as a refusal.</summary>
    public static bool IsSupported => OperatingSystem.IsLinux() || OperatingSystem.IsWindows() || OperatingSystem.IsMacOS();

    /// <summary>
    /// Interprets <see cref="IsListenerOwnedBy"/> so that it fails closed: only a definite true is trusted. An unknown
    /// result (an unsupported system, an unreadable table, a process that exited during the check) counts as false, because RPC that
    /// carries a seed must not go ahead without a confirmed owner.
    /// </summary>
    public static bool IsTrusted(bool? owned) => owned == true;

    /// <summary>Returns whether <paramref name="pid"/> owns the listener on <paramref name="port"/>, or null when the platform cannot tell.</summary>
    public static bool? IsListenerOwnedBy(int pid, int port)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return LinuxOwns(pid, port);
            }

            if (OperatingSystem.IsWindows())
            {
                return WindowsOwns(pid, port);
            }

            if (OperatingSystem.IsMacOS())
            {
                return MacOwns(pid, port);
            }
        }
        catch
        {
            // an unreadable table means the answer is unknown, which is never treated as yes
        }

        return null;
    }

    /// <summary>Classifies the listeners on a loopback port: none, only processes of the program's own account, at
    /// least one process of another account, or unknown (an unsupported system, an unreadable table).</summary>
    internal enum Listener
    {
        None,
        CurrentUser,
        OtherUser,
        Unknown,
    }

    /// <summary>
    /// Returns who runs the listeners that could accept a local connection on <paramref name="port"/>, meaning those
    /// bound to a loopback address (127.0.0.0/8, ::1, ::ffff:127.0.0.0/104) or to all addresses, over IPv4 and IPv6.
    /// The result is <see cref="Listener.CurrentUser"/> only when at least one exists and all of them run under the
    /// program's own account. On Windows, a process whose account cannot be read (usually another account's) is
    /// counted as another account's.
    /// </summary>
    public static Listener ListenerOwner(int port)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return LinuxListenerOwner(ReadLines("/proc/net/tcp"), ReadLines("/proc/net/tcp6"), port, geteuid());
            }

            if (OperatingSystem.IsWindows())
            {
                return WindowsListenerOwner(port);
            }

            if (OperatingSystem.IsMacOS())
            {
                return MacListenerOwner(port);
            }
        }
        catch
        {
            // an unreadable table leaves the owner unknown
        }

        return Listener.Unknown;
    }

    private static IEnumerable<string> ReadLines(string path) => File.Exists(path) ? File.ReadLines(path) : [];

    /// <summary>
    /// Returns the ids of every process listening where a local connection to <paramref name="port"/> could arrive (the
    /// listeners <see cref="ListenerOwner"/> counts), or null when any of them cannot be named: an unsupported system,
    /// an unreadable table, or on Linux a socket that no readable process holds (another account's). An empty list means
    /// nothing listens.
    /// </summary>
    public static IReadOnlyList<int>? ListenerProcessIds(int port)
    {
        try
        {
            if (OperatingSystem.IsLinux())
            {
                return LinuxListenerProcessIds(port);
            }

            if (OperatingSystem.IsWindows())
            {
                return WindowsListenerProcessIds(port);
            }

            if (OperatingSystem.IsMacOS())
            {
                return MacListeners.ReadNetstat() is { } lines ? MacListeners.ListenerPids(lines, port).Distinct().ToList() : null;
            }
        }
        catch
        {
            // an unreadable table leaves the processes unknown
        }

        return null;
    }

    private static List<int>? LinuxListenerProcessIds(int port)
    {
        string hexPort = port.ToString("X4", CultureInfo.InvariantCulture);
        var inodes = new HashSet<string>(StringComparer.Ordinal);
        foreach ((IEnumerable<string> lines, bool v6) in new[] { (ReadLines("/proc/net/tcp"), false), (ReadLines("/proc/net/tcp6"), true) })
        {
            foreach (string line in lines.Skip(1))
            {
                string[] columns = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                int colonAt = columns.Length > 9 ? columns[1].IndexOf(':', StringComparison.Ordinal) : -1;
                if (colonAt >= 0 && columns[3] == "0A" && columns[1][(colonAt + 1)..] == hexPort && ReachableFromLoopback(columns[1][..colonAt], v6))
                {
                    inodes.Add(columns[9]);
                }
            }
        }

        return HoldersOf(inodes, ProcessSockets());
    }

    /// <summary>Lists each process of /proc with the targets of its open descriptors, an empty list for a process
    /// whose descriptors cannot be read (another account's, or one that has exited).</summary>
    private static IEnumerable<(int Pid, IReadOnlyList<string> FdTargets)> ProcessSockets()
    {
        foreach (string dir in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(dir), NumberStyles.None, CultureInfo.InvariantCulture, out int pid))
            {
                continue;
            }

            var targets = new List<string>();
            try
            {
                foreach (string fd in Directory.EnumerateFileSystemEntries(Path.Combine(dir, "fd")))
                {
                    if (new FileInfo(fd).LinkTarget is { } target)
                    {
                        targets.Add(target);
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or DirectoryNotFoundException or IOException)
            {
                // another account's process, or one that has exited
            }

            yield return (pid, targets);
        }
    }

    /// <summary>Returns every process that holds one of the listening sockets <paramref name="inodes"/>, all of them
    /// when several share a socket (a forked child, or SCM_RIGHTS), or null when a socket is held by no process that
    /// could be read (another account's). The whole process list is scanned: stopping at the first holder of each
    /// socket would report one of two holders.</summary>
    internal static List<int>? HoldersOf(HashSet<string> inodes, IEnumerable<(int Pid, IReadOnlyList<string> FdTargets)> processes)
    {
        var pids = new HashSet<int>();
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach ((int pid, IReadOnlyList<string> targets) in processes)
        {
            foreach (string target in targets)
            {
                if (target.StartsWith("socket:[", StringComparison.Ordinal) && target.EndsWith(']')
                    && inodes.Contains(target["socket:[".Length..^1]))
                {
                    found.Add(target["socket:[".Length..^1]);
                    pids.Add(pid);
                }
            }
        }

        return found.Count == inodes.Count ? [.. pids.Order()] : null;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static List<int>? WindowsListenerProcessIds(int port)
    {
        List<MibTcpRowOwnerPid>? v4 = ReadListenerTable<MibTcpRowOwnerPid>(AfInet);
        List<MibTcp6RowOwnerPid>? v6 = ReadListenerTable<MibTcp6RowOwnerPid>(AfInet6);
        if (v4 is null || v6 is null)
        {
            return null;
        }

        return v4
            .Where(r => RowPort(r.LocalPort) == port && (r.LocalAddr == 0 || (r.LocalAddr & 0xFF) == 127))
            .Select(r => (int)r.OwningPid)
            .Concat(v6.Where(r => RowPort(r.LocalPort) == port && ReachableFromLoopback(r.LocalAddr)).Select(r => (int)r.OwningPid))
            .Distinct()
            .ToList();
    }

    [DllImport("libc")]
    private static extern uint geteuid();

    /// <summary>Implements <see cref="ListenerOwner"/> on Linux from the lines of /proc/net/tcp and /proc/net/tcp6,
    /// where the eighth column is the uid that opened the socket.</summary>
    internal static Listener LinuxListenerOwner(IEnumerable<string> tcp, IEnumerable<string> tcp6, int port, uint euid)
    {
        string hexPort = port.ToString("X4", CultureInfo.InvariantCulture);
        bool hasListener = false;
        foreach ((IEnumerable<string> lines, bool v6) in new[] { (tcp, false), (tcp6, true) })
        {
            foreach (string line in lines.Skip(1))
            {
                string[] columns = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (columns.Length < 8 || columns[3] != "0A")
                {
                    continue; // not in the LISTEN state
                }

                int colonAt = columns[1].IndexOf(':', StringComparison.Ordinal);
                if (colonAt < 0 || columns[1][(colonAt + 1)..] != hexPort || !ReachableFromLoopback(columns[1][..colonAt], v6))
                {
                    continue;
                }

                hasListener = true;
                if (!uint.TryParse(columns[7], NumberStyles.None, CultureInfo.InvariantCulture, out uint uid) || uid != euid)
                {
                    return Listener.OtherUser;
                }
            }
        }

        return hasListener ? Listener.CurrentUser : Listener.None;
    }

    /// <summary>Returns true for a /proc/net address (hex, 32-bit words in host order) that a connection to 127.0.0.1
    /// or ::1 can reach, that is a loopback address or the wildcard.</summary>
    private static bool ReachableFromLoopback(string hex, bool v6)
    {
        if (!v6)
        {
            return hex.Length == 8 && (hex == "00000000" || hex.EndsWith("7F", StringComparison.Ordinal)); // 0.0.0.0, 127.x.y.z
        }

        return hex.Length == 32
               && (hex == "00000000000000000000000000000000" // ::
                   || hex == "00000000000000000000000001000000" // ::1
                   || (hex.StartsWith("0000000000000000FFFF0000", StringComparison.Ordinal) && hex.EndsWith("7F", StringComparison.Ordinal))); // ::ffff:127.x.y.z
    }

    // Linux ownership comes from /proc/net/tcp and /proc/<pid>/fd.

    private static bool? LinuxOwns(int pid, int port)
    {
        HashSet<string> listeners = LinuxListenerSockets(File.ReadLines("/proc/net/tcp"), ReadLines("/proc/net/tcp6"), port);
        if (listeners.Count == 0)
        {
            return false; // no visible listener on that port
        }

        // A process that has exited and been reaped owns nothing. That is the hijack scenario itself (the child
        // could not bind because another process holds the port, and then exited), so a missing /proc entry is a
        // definite false rather than an unknown.
        var childSockets = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (string fd in Directory.EnumerateFileSystemEntries($"/proc/{pid}/fd"))
            {
                string? target = new FileInfo(fd).LinkTarget; // "socket:[12345]"
                if (target is not null && target.StartsWith("socket:[", StringComparison.Ordinal) && target.EndsWith(']'))
                {
                    childSockets.Add(target["socket:[".Length..^1]);
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }

        return listeners.All(childSockets.Contains);
    }

    /// <summary>
    /// Returns the socket inodes (tenth column) of every listener that a connection to 127.0.0.1:<paramref name="port"/>
    /// could reach, from the lines of /proc/net/tcp and /proc/net/tcp6. The local_address column reads like
    /// "0100007F:1F90" (the address as hex in host byte order, then the port), and state 0A is LISTEN. A wildcard
    /// listener (0.0.0.0, or :: in tcp6, which accepts IPv4 unless it is IPv6-only) and a listener on ::ffff:127.0.0.1
    /// would receive such connections too, so all of these listeners have to belong to the child, not just one of
    /// them (SO_REUSEPORT allows several).
    /// </summary>
    internal static HashSet<string> LinuxListenerSockets(IEnumerable<string> tcp, IEnumerable<string> tcp6, int port)
    {
        string hexPort = ":" + port.ToString("X4", CultureInfo.InvariantCulture);
        var listeners = new HashSet<string>(StringComparer.Ordinal);
        foreach ((IEnumerable<string> lines, string[] addresses) in new[]
                 {
                     (tcp, new[] { "0100007F", "00000000" }),
                     (tcp6, new[] { "0000000000000000FFFF00000100007F", "00000000000000000000000000000000" }),
                 })
        {
            foreach (string line in lines.Skip(1))
            {
                string[] columns = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (columns.Length > 9 && columns[3] == "0A" && addresses.Any(a => columns[1] == a + hexPort))
                {
                    listeners.Add(columns[9]);
                }
            }
        }

        return listeners;
    }

    // macOS ownership comes from the kernel socket table as netstat prints it (see MacListeners).

    private static bool? MacOwns(int pid, int port) =>
        MacListeners.ReadNetstat() is { } lines ? MacListeners.OnlyListenerIs(lines, port, pid) : null;

    private static Listener MacListenerOwner(int port) =>
        MacListeners.ReadNetstat() is { } lines
            ? MacListeners.ListenerOwner(lines, port, geteuid(), MacListeners.UidOf)
            : Listener.Unknown;

    // Windows ownership comes from GetExtendedTcpTable with TCP_TABLE_OWNER_PID_LISTENER.

    private const int AfInet = 2;
    private const int TcpTableOwnerPidListener = 3;
    private const uint NoError = 0;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint LoopbackNetworkOrder = 0x0100007F; // 127.0.0.1 in the byte order the table uses

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder, int ulAf, int tableClass, uint reserved);

    private const int AfInet6 = 23;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    /// <summary>Returns the rows of one Windows listener table (IPv4 or IPv6), or null when it cannot be read.</summary>
    private static List<T>? ReadListenerTable<T>(int family)
        where T : struct
    {
        int size = 0;
        uint status = GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, TcpTableOwnerPidListener, 0);
        for (int attempt = 0; attempt < 4 && status == ErrorInsufficientBuffer; attempt++)
        {
            IntPtr table = Marshal.AllocHGlobal(size);
            try
            {
                status = GetExtendedTcpTable(table, ref size, false, family, TcpTableOwnerPidListener, 0);
                if (status != NoError)
                {
                    continue; // the table grew between the two calls, so the loop tries again with the new size
                }

                int count = Marshal.ReadInt32(table);
                int rowSize = Marshal.SizeOf<T>();
                var rows = new List<T>(count);
                for (int i = 0; i < count; i++)
                {
                    rows.Add(Marshal.PtrToStructure<T>(table + 4 + (i * rowSize)));
                }

                return rows;
            }
            finally
            {
                Marshal.FreeHGlobal(table);
            }
        }

        return status == NoError ? [] : null;
    }

    /// <summary>Returns the port of a table row, which keeps it in network byte order in the low 16 bits.</summary>
    private static int RowPort(uint localPort) => (int)(((localPort & 0xFF) << 8) | ((localPort >> 8) & 0xFF));

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static Listener WindowsListenerOwner(int port)
    {
        List<MibTcpRowOwnerPid>? v4 = ReadListenerTable<MibTcpRowOwnerPid>(AfInet);
        List<MibTcp6RowOwnerPid>? v6 = ReadListenerTable<MibTcp6RowOwnerPid>(AfInet6);
        if (v4 is null || v6 is null)
        {
            return Listener.Unknown;
        }

        // IPv4 rows count for 0.0.0.0 and for 127.x.y.z, whose first octet is the low byte of the network-order value.
        IEnumerable<uint> owners = v4
            .Where(r => RowPort(r.LocalPort) == port && (r.LocalAddr == 0 || (r.LocalAddr & 0xFF) == 127))
            .Select(r => r.OwningPid)
            .Concat(v6
                .Where(r => RowPort(r.LocalPort) == port && ReachableFromLoopback(r.LocalAddr))
                .Select(r => r.OwningPid));

        bool hasListener = false;
        foreach (uint pid in owners.Distinct())
        {
            hasListener = true;
            if (!RunsAsCurrentUser(pid))
            {
                return Listener.OtherUser;
            }
        }

        return hasListener ? Listener.CurrentUser : Listener.None;
    }

    /// <summary>Returns true for an IPv6 table address that a connection to ::1 or 127.0.0.1 can reach (::, ::1 or ::ffff:127.x.y.z).</summary>
    private static bool ReachableFromLoopback(byte[] address)
    {
        if (address is not { Length: 16 })
        {
            return false;
        }

        bool isZeroPrefix = address.AsSpan(0, 10).IndexOfAnyExcept((byte)0) < 0;
        bool isWildcard = isZeroPrefix && address.AsSpan(10).IndexOfAnyExcept((byte)0) < 0;
        bool isLoopback = isZeroPrefix && address.AsSpan(10, 5).IndexOfAnyExcept((byte)0) < 0 && address[15] == 1;
        bool isMappedLoopback = isZeroPrefix && address[10] == 0xFF && address[11] == 0xFF && address[12] == 127;
        return isWildcard || isLoopback || isMappedLoopback;
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    /// <summary>Returns true when process <paramref name="pid"/> runs under the program's own account. A process whose
    /// account cannot be read (another account's, a protected one, or one that has exited) returns false.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool RunsAsCurrentUser(uint pid)
    {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            if (!OpenProcessToken(process, TokenQuery, out IntPtr token))
            {
                return false;
            }

            try
            {
                using var theirs = new System.Security.Principal.WindowsIdentity(token);
                using var mine = System.Security.Principal.WindowsIdentity.GetCurrent();
                return theirs.User is { } user && mine.User is { } me && user.Equals(me);
            }
            finally
            {
                _ = CloseHandle(token);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            _ = CloseHandle(process);
        }
    }

    private static bool? WindowsOwns(int pid, int port)
    {
        List<MibTcpRowOwnerPid>? rows = ReadListenerTable<MibTcpRowOwnerPid>(AfInet);
        List<MibTcp6RowOwnerPid>? rows6 = ReadListenerTable<MibTcp6RowOwnerPid>(AfInet6);
        if (rows is null || rows6 is null)
        {
            return null;
        }

        IEnumerable<(uint, int, uint)> v4 = rows.Select(r => (r.LocalAddr, RowPort(r.LocalPort), r.OwningPid));
        IEnumerable<(uint, int, uint)> v6 = rows6
            .Select(r => (Address: AsIpv4Listener(r.LocalAddr), Port: RowPort(r.LocalPort), r.OwningPid))
            .Where(r => r.Address is not null)
            .Select(r => (r.Address!.Value, r.Port, r.OwningPid));
        return WindowsRowsOwnedBy(v4.Concat(v6), pid, port);
    }

    /// <summary>Maps an IPv6 listener address that accepts connections to 127.0.0.1 onto its IPv4 table form:
    /// ::ffff:127.0.0.1 becomes 127.0.0.1, and :: (dual-stack unless IPv6-only) becomes the wildcard 0.0.0.0. Returns
    /// null for any other address, since ::1 and the rest never receive such connections.</summary>
    internal static uint? AsIpv4Listener(byte[]? address)
    {
        if (address is not { Length: 16 } || address.AsSpan(0, 10).IndexOfAnyExcept((byte)0) >= 0)
        {
            return null;
        }

        if (address.AsSpan(10).IndexOfAnyExcept((byte)0) < 0)
        {
            return 0; // ::
        }

        return address[10] == 0xFF && address[11] == 0xFF && address[12] == 127 && address[13] == 0 && address[14] == 0 && address[15] == 1
            ? LoopbackNetworkOrder
            : null;
    }

    /// <summary>
    /// Implements <see cref="IsListenerOwnedBy"/> on Windows from the listener tables, with IPv6 rows mapped by
    /// <see cref="AsIpv4Listener"/> so that dual-stack listeners count. The result is true when the child listens on
    /// the target port and all listeners capable of receiving the connection belong to it. Refuse a foreign
    /// wildcard even when the child owns the more specific address. Do not rely on bind precedence.
    /// </summary>
    internal static bool WindowsRowsOwnedBy(IEnumerable<(uint LocalAddr, int Port, uint Pid)> rows, int pid, int port)
    {
        bool found = false;
        foreach ((uint address, int rowPort, uint owner) in rows)
        {
            // Only the loopback address and the wildcard (both in the table's network byte order) can receive a
            // connection to 127.0.0.1, so every other row is skipped.
            if (rowPort != port || (address != LoopbackNetworkOrder && address != 0))
            {
                continue;
            }

            if (owner != (uint)pid)
            {
                return false;
            }

            found = true;
        }

        return found;
    }
}
