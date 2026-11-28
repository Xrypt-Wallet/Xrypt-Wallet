using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Xrypt.Engine.Browser;

/// <summary>
/// Starts Xrypt from the native host so that the app outlives the host. A browser ends its native host
/// once the message is answered (Firefox on Windows closes the job object holding the host), so the app
/// starts outside that job and inherits none of the host's handles. The host's standard streams are the
/// browser's message pipes, and the app must not keep them open.
/// </summary>
public static class BackgroundStarter
{
    /// <summary>Starts <paramref name="executable"/> without arguments and returns false when the start fails.</summary>
    public static bool Launch(string executable)
    {
        if (string.IsNullOrWhiteSpace(executable) || !Path.IsPathFullyQualified(executable) || !File.Exists(executable))
        {
            return false;
        }

        try
        {
            return OperatingSystem.IsWindows() ? LaunchWindows(executable) : LaunchUnix(executable);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool LaunchWindows(string executable)
    {
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
        string? directory = Path.GetDirectoryName(executable);

        // The first attempt breaks away from the browser's job. Without a job, or when the job forbids
        // breakaway, a plain start is the only option left.
        foreach (uint flags in CreationFlagsToTry)
        {
            // Each attempt gets a new buffer, because CreateProcessW may write into the command line.
            if (CreateProcessW(executable, WindowsCommandLine(executable), IntPtr.Zero, IntPtr.Zero, bInheritHandles: false, flags, IntPtr.Zero, directory, ref si, out PROCESS_INFORMATION pi))
            {
                AllowForeground(pi.dwProcessId); // lets the app window open in front of the browser
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns the command line for <paramref name="executable"/> as the quoted path and a terminating
    /// NUL, in a writable buffer of its own, since CreateProcessW may modify it and must not receive an immutable
    /// string. The program is also passed separately (lpApplicationName), so Windows does not search for it.</summary>
    internal static char[] WindowsCommandLine(string executable) => ("\"" + executable + "\"\0").ToCharArray();

    private static bool LaunchUnix(string executable)
    {
        // The shell backgrounds the app and exits at once, so its exit code says nothing about the start. A file
        // this account cannot run (no execute bit, a noexec mount) is therefore reported here.
        if (!CanExecute(executable))
        {
            return false;
        }

        // The shell detaches the app (in a new session where setsid exists) with its streams on /dev/null and
        // exits, so the app never holds the host's pipes.
        string setsid = SetsidPaths.FirstOrDefault(File.Exists) ?? string.Empty;
        var psi = new ProcessStartInfo("/bin/sh")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("\"$@\" </dev/null >/dev/null 2>&1 &");
        psi.ArgumentList.Add("xrypt-open");
        if (setsid.Length > 0)
        {
            psi.ArgumentList.Add(setsid);
        }

        psi.ArgumentList.Add(executable);
        using Process? shell = Process.Start(psi);
        if (shell is null)
        {
            return false;
        }

        shell.StandardInput.Close();
        return shell.WaitForExit(5000) && shell.ExitCode == 0;
    }

    private static readonly string[] SetsidPaths = ["/usr/bin/setsid", "/bin/setsid"];

    private const int ExecuteAccess = 1; // X_OK

    /// <summary>Returns whether this account may run the file, as exec would decide, noexec mounts included.</summary>
    internal static bool CanExecute(string path)
    {
        try
        {
            return !OperatingSystem.IsWindows() && File.Exists(path) && Access(System.Text.Encoding.UTF8.GetBytes(path + "\0"), ExecuteAccess) == 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return true; // access() is unavailable, so the start attempt decides
        }
    }

    [DllImport("libc", EntryPoint = "access", SetLastError = true)]
    private static extern int Access(byte[] path, int mode);

    private const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;
    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

    /// <summary>Lists the creation flags in order: break away from the browser's job, then a plain start.</summary>
    private static readonly uint[] CreationFlagsToTry =
    [
        CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT,
        CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT,
    ];

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(string lpApplicationName, char[] lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string? lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Lets process <paramref name="processId"/> take the foreground when this process holds that right,
    /// which it does when the browser or shell the user just clicked in started it. The caller has verified that
    /// the process runs Xrypt, and the right goes to that process alone. Windows only; elsewhere, or when the call
    /// is unavailable, nothing happens.</summary>
    public static void AllowForeground(int processId)
    {
        if (OperatingSystem.IsWindows() && processId > 0)
        {
            try
            {
                AllowSetForegroundWindow(processId);
            }
            catch (EntryPointNotFoundException)
            {
            }
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AllowSetForegroundWindow(int processId);
}
