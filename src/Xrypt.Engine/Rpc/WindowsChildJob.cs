using System.Diagnostics;
using System.Runtime.InteropServices;
using Xrypt.Engine.Logging;

namespace Xrypt.Engine.Rpc;

/// <summary>
/// Binds child processes to the lifetime of this process on Windows through a job object with KILL_ON_JOB_CLOSE.
/// Without the job, a crash or a forced kill of Xrypt would leave monero-wallet-rpc running with the wallet open on
/// an unauthenticated loopback port, where any local process could drive it. Windows closes the job handle when this
/// process ends for any reason, and that terminates every assigned child. Other platforms do nothing here.
/// </summary>
internal static class WindowsChildJob
{
    private static readonly object Gate = new();
    private static IntPtr _job; // left open on purpose, because the OS closing it when the process ends is what kills the children

    /// <summary>Adds a started child to the kill-on-close job. A failure is logged and does not stop the launch,
    /// because the explicit kill on dispose still applies.</summary>
    public static void TryAssign(Process child)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            lock (Gate)
            {
                if (_job == IntPtr.Zero)
                {
                    _job = CreateJob();
                }

                if (_job != IntPtr.Zero && !AssignProcessToJobObject(_job, child.Handle))
                {
                    Log.WarnOnce("child-job-assign", $"wallet-rpc was not added to the kill-on-close job (error {Marshal.GetLastWin32Error()}).");
                }
            }
        }
        catch (Exception ex)
        {
            Log.WarnOnce("child-job-add", "Adding wallet-rpc to the kill-on-close job threw " + ex.GetType().Name);
        }
    }

    private static IntPtr CreateJob()
    {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            Log.WarnOnce("child-job-create", $"CreateJobObject failed (error {Marshal.GetLastWin32Error()}).");
            return IntPtr.Zero;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = { LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE },
        };

        int size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr native = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, native, fDeleteOld: false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, native, (uint)size))
            {
                Log.WarnOnce("child-job-limit", $"SetInformationJobObject failed (error {Marshal.GetLastWin32Error()}).");
                CloseHandle(job);
                return IntPtr.Zero;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(native);
        }

        return job;
    }

    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    private const int JobObjectExtendedLimitInformation = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int jobObjectInfoClass, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
