using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Xrypt.Engine.Memory;

/// <summary>Whose programs a user namespace lets in from outside it: root's alone, or an ordinary account's too.</summary>
internal enum NamespaceOwner
{
    /// <summary>Root, or this process is in the first namespace of the system.</summary>
    Root,

    /// <summary>An account this process can see from inside, as in a rootless container.</summary>
    Account,

    /// <summary>The system did not say.</summary>
    Unknown,
}

/// <summary>
/// The kernel side of Enhanced Security on Linux: keeps the other programs of this account out of a process's memory.
/// <para>
/// A process that is not dumpable (<c>PR_SET_DUMPABLE</c> 0) can be read or traced by root alone: its <c>/proc</c> files
/// belong to root, and <c>/proc/&lt;pid&gt;/mem</c>, <c>process_vm_readv</c> and <c>ptrace</c> are refused whatever
/// <c>kernel.yama.ptrace_scope</c> says, for the program that started it too. The flag lasts until the next exec.
/// </para>
/// <para>
/// The flag alone is not enough for a .NET program. Its diagnostics port, a socket any program of the account may use,
/// loads a library into the process on request. The runtime closes the port only when <c>DOTNET_EnableDiagnostics=0</c>
/// is in the environment it starts with, so the program starts itself again with it (<see cref="CloseDiagnosticsPort"/>).
/// </para>
/// </summary>
internal static class LinuxHardening
{
    internal const string DiagnosticsVariable = "DOTNET_EnableDiagnostics";

    private const int PrGetDumpable = 3;
    private const int PrSetDumpable = 4;
    private const int PrSetPtracer = 0x59616D61;
    private const nuint NsGetOwnerUid = 0xB704;

    /// <summary>Gets whether this process started with the runtime's diagnostics port closed.</summary>
    internal static bool DiagnosticsPortClosed => Environment.GetEnvironmentVariable(DiagnosticsVariable) == "0";

    /// <summary>
    /// Replaces this process with the same program, the same arguments and the same process id, started with the
    /// diagnostics port closed. Does nothing when the port is closed already. It returns only then, or when the system
    /// refused, so the caller goes on and <see cref="DiagnosticsPortClosed"/> tells which. Call it before the program
    /// takes a lock or starts a child.
    /// </summary>
    internal static unsafe void CloseDiagnosticsPort()
    {
        if (!OperatingSystem.IsLinux() || DiagnosticsPortClosed || Environment.ProcessPath is not { } program)
        {
            return;
        }

        try
        {
            // The raw bytes from the kernel, so a name that is not valid UTF-8 arrives unchanged.
            List<byte[]> arguments = Split(File.ReadAllBytes("/proc/self/cmdline"));
            List<byte[]> environment = Split(File.ReadAllBytes("/proc/self/environ"));
            byte[] prefix = Encoding.ASCII.GetBytes(DiagnosticsVariable + "=");
            environment.RemoveAll(entry => entry.AsSpan().StartsWith(prefix));
            environment.Add([.. prefix, (byte)'0', 0]);

            // The new start makes no diagnostics files, and nothing would remove those of this one.
            foreach (string name in (string[])[$"dotnet-diagnostic-{Environment.ProcessId}-*", $"clr-debug-pipe-{Environment.ProcessId}-*"])
            {
                foreach (string file in Directory.GetFiles(Path.GetTempPath(), name))
                {
                    File.Delete(file);
                }
            }

            using var argv = new NativeStrings(arguments);
            using var envp = new NativeStrings(environment);
            _ = prctl(PrSetPtracer, 0, 0, 0, 0); // see TakeBackTracing: the new start would have it from its first instruction
            _ = execve(CString(program), argv.Pointer, envp.Pointer); // returns only on failure
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException)
        {
            // the caller reports that the port is still open
        }
    }

    /// <summary>
    /// Takes back the permission to trace this process that <c>PR_SET_PTRACER</c> gave to other programs. A library loaded
    /// through the diagnostics port of the first start can give it, and it lasts through the exec, so where
    /// <c>kernel.yama.ptrace_scope</c> is 1 any program of the account could open the memory of the new start until that
    /// one closes itself. Call it first in a program that starts with the port closed.
    /// </summary>
    internal static void TakeBackTracing()
    {
        try
        {
            if (OperatingSystem.IsLinux() && DiagnosticsPortClosed)
            {
                _ = prctl(PrSetPtracer, 0, 0, 0, 0); // refused by a kernel without Yama, which knows no such permission
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // no permission was given this way either
        }
    }

    /// <summary>
    /// Returns whose programs may do everything to this process from outside its user namespace, closed or not. The kernel
    /// gives the account that made a namespace every right over what runs in it, and a rootless container or sandbox is
    /// one that the user's own account made. A namespace made by root (LXD, for example) lets in nobody that was kept out
    /// before.
    /// </summary>
    internal static NamespaceOwner OwnerOfNamespace()
    {
        const string Namespaces = "/proc/self/ns", User = Namespaces + "/user";
        try
        {
            string[] known = Directory.GetFileSystemEntries(Namespaces);
            if (known.Length > 0 && !known.Contains(User))
            {
                return NamespaceOwner.Root; // a kernel built without user namespaces
            }

            string map = File.ReadAllText("/proc/self/uid_map");
            if (IsFirstNamespace(map))
            {
                return NamespaceOwner.Root;
            }

            uint unmapped = uint.Parse(File.ReadAllText("/proc/sys/kernel/overflowuid"), CultureInfo.InvariantCulture);
            using SafeFileHandle space = File.OpenHandle(User);
            return OwnerOf(ioctl(space, NsGetOwnerUid, out uint owner) == 0 ? owner : null, unmapped, geteuid());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException or OverflowException
                                       or DllNotFoundException or EntryPointNotFoundException)
        {
            return NamespaceOwner.Unknown;
        }
    }

    /// <summary>Returns whether <c>/proc/self/uid_map</c> maps every id to itself, as the first namespace of the system does.
    /// Only root can write that map for another one.</summary>
    internal static bool IsFirstNamespace(string uidMap) =>
        uidMap.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) is ["0", "0", "4294967295"];

    /// <summary>Decides, in any other namespace, from the owner as the kernel names it inside (null when it did not), the id
    /// the kernel uses for an account that the namespace does not map, and the account of this process. An owner that is not
    /// mapped is taken for root of the system. A mapped one counts as an account even when it is root there, because a
    /// namespace inside a rootless container looks the same.</summary>
    internal static NamespaceOwner OwnerOf(uint? owner, uint unmapped, uint self) =>
        owner is not { } seen ? NamespaceOwner.Unknown
        : seen == unmapped && self != unmapped ? NamespaceOwner.Root
        : NamespaceOwner.Account;

    /// <summary>Returns whether <c>/proc</c> is mounted so that it hides the processes this account may not trace, a closed
    /// one among them, from the lines of <c>/proc/self/mountinfo</c>. Of several mounts the last one counts.</summary>
    internal static bool HidesProcesses(IEnumerable<string> mountinfo)
    {
        const string Name = "hidepid=";
        string? options = null;
        foreach (string line in mountinfo)
        {
            // <id> <parent> <device> <root> <mount point> <options> [fields] - <type> <source> <super options>
            string[] halves = line.Split(" - ", 2);
            if (halves.Length == 2 && halves[0].Split(' ') is [_, _, _, _, "/proc", ..])
            {
                options = halves[1].Split(' ') is ["proc", _, var super] ? super : null;
            }
        }

        return options?.Split(',').FirstOrDefault(o => o.StartsWith(Name, StringComparison.Ordinal)) is { } hidden
               && hidden[Name.Length..] is not ("0" or "off");
    }

    /// <summary>Makes this process not dumpable and returns whether the kernel confirms it. Child processes are not
    /// covered, because the flag comes back at exec.</summary>
    internal static bool CloseSelf()
    {
        try
        {
            return prctl(PrSetDumpable, 0, 0, 0, 0) == 0 && prctl(PrGetDumpable, 0, 0, 0, 0) == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    /// <summary>
    /// Returns whether the kernel keeps this account's programs out of process <paramref name="pid"/>: its <c>/proc</c>
    /// files belong to someone else (root), which the kernel does for a process that is not dumpable. Unreadable counts
    /// as no. For root itself nothing is closed, so the answer is no there too.
    /// </summary>
    internal static bool IsClosed(int pid)
    {
        const int AtFdCwd = -100;
        const uint StatxUid = 0x8;
        const int UidOffset = 20; // stx_uid in struct statx, whose layout is the same on every architecture
        byte[] buffer = new byte[256];
        try
        {
            return statx(AtFdCwd, CString($"/proc/{pid}/fd"), 0, StatxUid, buffer) == 0
                   && (BitConverter.ToUInt32(buffer, 0) & StatxUid) != 0
                   && BitConverter.ToUInt32(buffer, UidOffset) != geteuid();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    /// <summary>Returns whether a program traces process <paramref name="pid"/>. A tracer that attached before the
    /// process was closed keeps its hold on it. Unreadable counts as yes.</summary>
    internal static bool IsTraced(int pid)
    {
        try
        {
            return TracerOf(File.ReadLines($"/proc/{pid}/status")) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>Returns the process id after <c>TracerPid:</c> in the lines of <c>/proc/&lt;pid&gt;/status</c>, 0 when nobody
    /// traces the process, or -1 when the line is missing or unreadable.</summary>
    internal static int TracerOf(IEnumerable<string> status)
    {
        const string Name = "TracerPid:";
        string? line = status.FirstOrDefault(l => l.StartsWith(Name, StringComparison.Ordinal));
        return line is not null && int.TryParse(line.AsSpan(Name.Length), out int tracer) ? tracer : -1;
    }

    /// <summary>Splits the NUL-terminated strings of <c>/proc/self/cmdline</c> and <c>environ</c>, each kept with its
    /// NUL.</summary>
    internal static List<byte[]> Split(byte[] block)
    {
        var parts = new List<byte[]>();
        for (int start = 0; start < block.Length;)
        {
            int end = Array.IndexOf(block, (byte)0, start);
            end = end < 0 ? block.Length : end;
            parts.Add([.. block.AsSpan(start, end - start), 0]);
            start = end + 1;
        }

        return parts;
    }

    private static byte[] CString(string text) => [.. Encoding.UTF8.GetBytes(text), 0];

    /// <summary>A NULL-terminated array of C strings, as execve takes them.</summary>
    private sealed unsafe class NativeStrings : IDisposable
    {
        private readonly int _count;

        public NativeStrings(List<byte[]> strings)
        {
            _count = strings.Count;
            Pointer = (byte**)NativeMemory.AllocZeroed((nuint)(_count + 1), (nuint)sizeof(byte*));
            for (int i = 0; i < _count; i++)
            {
                Pointer[i] = (byte*)NativeMemory.Alloc((nuint)strings[i].Length);
                strings[i].CopyTo(new Span<byte>(Pointer[i], strings[i].Length));
            }
        }

        public byte** Pointer { get; }

        public void Dispose()
        {
            for (int i = 0; i < _count; i++)
            {
                NativeMemory.Free(Pointer[i]);
            }

            NativeMemory.Free(Pointer);
        }
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int prctl(int option, nuint arg2, nuint arg3, nuint arg4, nuint arg5);

    [DllImport("libc", SetLastError = true)]
    private static extern unsafe int execve(byte[] path, byte** argv, byte** envp);

    [DllImport("libc", SetLastError = true)]
    private static extern int statx(int directory, byte[] path, int flags, uint mask, [Out] byte[] buffer);

    [DllImport("libc", SetLastError = true)]
    private static extern int ioctl(SafeFileHandle file, nuint request, out uint value);

    [DllImport("libc")]
    private static extern uint geteuid();
}
