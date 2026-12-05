using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Finds the processes that listen on a loopback port on macOS, which has no /proc. The list comes from the system
/// netstat(1) (<c>netstat -anv -p tcp</c>), which reads the kernel's socket table for every account and prints the
/// process that last used each socket. The parser takes the lines as input so that it is tested without a Mac, and
/// anything it cannot read gives an unknown pid (0), which the callers treat as a refusal.
/// <para>Why not libproc: it shows only the sockets of processes the caller may inspect, so a listener of another
/// account would be invisible. The kernel table that netstat prints has no such gap.</para>
/// </summary>
internal static class MacListeners
{
    private const string NetstatPath = "/usr/sbin/netstat";
    private const string PsPath = "/bin/ps";

    // netstat -v ends each row with the pid and then socket flags as hexadecimal fields (state, options, generation
    // count, flags), and the pid is found from what follows it, never by counting columns. Two layouts exist:
    //   macOS 15 (read from a CI runner):  "... 131072 131072   5565      0 00000 00000006 00000000000017a4 ..."
    //                                      that is rhiwat, shiwat, pid, epid, then the flags;
    //   the current Apple source:          "... 131072 131072 monero-wallet-r:5565   00000 00000006 ..."
    //                                      where the pid follows a process name (up to 16 characters, spaces possible).
    // Both are anchored to the fixed fields that end the row (state, options, gencnt, flags, flags1, usecnt, rtncnt,
    // fltrs), so a match cannot start earlier in the row: a process name such as "00000 00000000 x" would otherwise
    // make the receive high-water mark (rhiwat), which the socket's owner sets, read as the pid. A layout with another
    // number of trailing fields matches neither and gives an unknown pid.
    private const string RowTail =
        @"\s+[0-9a-fA-F]{5}\s+[0-9a-fA-F]{8}\s+[0-9a-fA-F]{16}\s+[0-9a-fA-F]{8}\s+[0-9a-fA-F]{8}\s+\d+\s+\d+\s+[0-9a-fA-F]{6}\s*$";

    private static readonly Regex PidBeforeEpid = new(
        @"(?<!\S)(\d+)\s+\d+" + RowTail,
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PidAfterName = new(
        @":(\d+)" + RowTail,
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>Returns the pid of every listener that a connection to 127.0.0.1:<paramref name="port"/> could reach,
    /// one entry per socket, from the lines of <c>netstat -anv -p tcp</c>. A listener bound to a loopback address
    /// (127.0.0.0/8, ::1) or to all addresses counts, over IPv4 and IPv6, since the wildcard one would receive the
    /// connection too. A pid that cannot be read is 0.</summary>
    internal static List<int> ListenerPids(IEnumerable<string> lines, int port) => ListenerPids(lines, port, out _);

    /// <inheritdoc cref="ListenerPids(IEnumerable{string}, int)"/>
    /// <param name="lines">The lines of <c>netstat -anv -p tcp</c>.</param>
    /// <param name="port">The port asked about.</param>
    /// <param name="layoutKnown">Set when the lines hold the column header the rows are read by (protocol, the two
    /// queues, local and foreign address, state). Without it an empty result says nothing about the port.</param>
    private static List<int> ListenerPids(IEnumerable<string> lines, int port, out bool layoutKnown)
    {
        var pids = new List<int>();
        layoutKnown = false;
        foreach (string line in lines)
        {
            string[] columns = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            layoutKnown |= columns is ["Proto", "Recv-Q", "Send-Q", "Local", "Address", "Foreign", "Address", "(state)", ..];
            if (columns.Length < 6 || !columns[0].StartsWith("tcp", StringComparison.Ordinal) || columns[5] != "LISTEN")
            {
                continue;
            }

            if (!TryParseLocal(columns[3], out string host, out int localPort) || localPort != port || !ReachableFromLoopback(host))
            {
                continue;
            }

            Match match = PidBeforeEpid.Match(line);
            if (!match.Success)
            {
                match = PidAfterName.Match(line);
            }

            pids.Add(match.Success && int.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int pid) ? pid : 0);
        }

        return pids;
    }

    /// <summary>Returns whether <paramref name="pid"/> is the only listener on <paramref name="port"/>: at least one
    /// is there and every one belongs to it. A listener with a pid that could not be read counts against it.</summary>
    internal static bool OnlyListenerIs(IEnumerable<string> lines, int port, int pid)
    {
        List<int> pids = ListenerPids(lines, port);
        return pid > 0 && pids.Count > 0 && pids.All(p => p == pid);
    }

    /// <summary>Implements <see cref="PortOwnerCheck.ListenerOwner"/> on macOS. <paramref name="uidOf"/> returns the
    /// account of a pid, or null when it cannot be read, which counts as another account's. No listener counts as
    /// <see cref="PortOwnerCheck.Listener.None"/> only in output of the known layout; in any other (a future netstat
    /// whose columns moved, so that every row was skipped) the owner is unknown, and the callers refuse.</summary>
    internal static PortOwnerCheck.Listener ListenerOwner(IEnumerable<string> lines, int port, uint euid, Func<int, uint?> uidOf)
    {
        List<int> pids = ListenerPids(lines, port, out bool layoutKnown);
        if (pids.Count == 0)
        {
            return layoutKnown ? PortOwnerCheck.Listener.None : PortOwnerCheck.Listener.Unknown;
        }

        foreach (int pid in pids.Distinct())
        {
            if (pid <= 0 || uidOf(pid) is not { } uid || uid != euid)
            {
                return PortOwnerCheck.Listener.OtherUser;
            }
        }

        return PortOwnerCheck.Listener.CurrentUser;
    }

    /// <summary>Runs the system netstat and returns its lines, or null when it is missing, fails or hangs.</summary>
    internal static List<string>? ReadNetstat() => Run(NetstatPath, "-a", "-n", "-v", "-p", "tcp");

    /// <summary>Returns the account that runs <paramref name="pid"/> through the system ps(1), or null.</summary>
    internal static uint? UidOf(int pid)
    {
        List<string>? lines = Run(PsPath, "-o", "uid=", "-p", pid.ToString(CultureInfo.InvariantCulture));
        return lines is { Count: > 0 } && uint.TryParse(lines[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out uint uid)
            ? uid
            : null;
    }

    /// <summary>Splits a netstat address such as "127.0.0.1.18081", "*.8080" or "::1.8080" into the host and the port,
    /// the port being what follows the last dot.</summary>
    internal static bool TryParseLocal(string local, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        int dot = local.LastIndexOf('.');
        if (dot <= 0 || !int.TryParse(local.AsSpan(dot + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port))
        {
            return false;
        }

        host = local[..dot];
        return true;
    }

    private static bool ReachableFromLoopback(string host) =>
        host is "*" or "0.0.0.0" or "::" or "::1"
        || host.StartsWith("127.", StringComparison.Ordinal)
        || host.StartsWith("::ffff:127.", StringComparison.OrdinalIgnoreCase);

    private static List<string>? Run(string path, params string[] arguments)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        var psi = new ProcessStartInfo
        {
            FileName = path, // an absolute path to a system program, never looked up on PATH
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.Environment["LC_ALL"] = "C";
        foreach (string argument in arguments)
        {
            psi.ArgumentList.Add(argument);
        }

        using Process? process = Process.Start(psi);
        if (process is null)
        {
            return null;
        }

        // Both streams drain while the process runs, so the timed wait is the only limit and a hung program is killed.
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(5000))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // the process exited by itself in the meantime
            }

            return null;
        }

        Task.WaitAll(output, error);
        return process.ExitCode == 0 ? [.. output.Result.Split('\n')] : null;
    }
}
