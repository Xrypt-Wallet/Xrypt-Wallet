using System.Diagnostics;
using System.Runtime.InteropServices;
using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the two parts of Enhanced Security: the input rule and the process memory protection.</summary>
public class EnhancedSecurityTests
{
    private const uint WM_LBUTTONDOWN = 0x0201;
    private const uint WM_KEYDOWN = 0x0100;
    private const uint WM_POINTERDOWN = 0x0246;
    private const uint WM_POINTERUPDATE = 0x0245;
    private const uint WM_NCPOINTERUPDATE = 0x0241;
    private const uint WM_NCPOINTERDOWN = 0x0242;
    private const uint WM_NCPOINTERUP = 0x0243;
    private const uint WM_CHAR = 0x0102;
    private const uint WM_MOUSEMOVE = 0x0200;

    [Theory]
    [InlineData(WM_LBUTTONDOWN)]
    [InlineData(WM_KEYDOWN)]
    [InlineData(WM_POINTERDOWN)]
    [InlineData(WM_POINTERUPDATE)]
    [InlineData(WM_NCPOINTERUPDATE)]
    [InlineData(WM_NCPOINTERDOWN)]
    [InlineData(WM_NCPOINTERUP)]
    public void DeviceAndSystemInputIsTrusted(uint message)
    {
        Assert.True(InputTrust.IsTrusted(message, sentByAnotherThread: false, InputTrust.OriginHardware));
        Assert.True(InputTrust.IsTrusted(message, sentByAnotherThread: false, InputTrust.OriginSystem));
    }

    [Theory]
    [InlineData(WM_LBUTTONDOWN)]
    [InlineData(WM_KEYDOWN)]
    [InlineData(WM_POINTERDOWN)]
    [InlineData(WM_POINTERUPDATE)] // the barrel button of a pen that touches
    [InlineData(WM_NCPOINTERUPDATE)]
    [InlineData(WM_NCPOINTERDOWN)]
    [InlineData(WM_NCPOINTERUP)]
    public void InjectedPostedAndSentInputIsRefused(uint message)
    {
        Assert.False(InputTrust.IsTrusted(message, sentByAnotherThread: false, InputTrust.OriginInjected));   // SendInput
        Assert.False(InputTrust.IsTrusted(message, sentByAnotherThread: false, InputTrust.OriginUnavailable)); // PostMessage
        Assert.False(InputTrust.IsTrusted(message, sentByAnotherThread: true, InputTrust.OriginHardware));    // SendMessage
        Assert.False(InputTrust.IsTrusted(message, sentByAnotherThread: false, origin: null));                // unknown source
    }

    [Theory]
    [InlineData(WM_CHAR)]
    [InlineData(WM_MOUSEMOVE)]
    [InlineData(0x0249u)] // WM_POINTERENTER
    [InlineData(0x024Au)] // WM_POINTERLEAVE
    [InlineData(0x000Fu)] // WM_PAINT
    public void NonActionMessagesAlwaysPass(uint message)
    {
        Assert.False(InputTrust.IsAction(message));
        Assert.True(InputTrust.IsTrusted(message, sentByAnotherThread: true, InputTrust.OriginInjected));
    }

    [Theory]
    [InlineData(WM_CHAR)]
    [InlineData(0x0109u)] // WM_UNICHAR
    [InlineData(0x0302u)] // WM_PASTE
    public void TextMessagesAreSeparateFromActions(uint message)
    {
        Assert.True(InputTrust.IsText(message));
        Assert.False(InputTrust.IsAction(message));
    }

    private const uint WM_KEYUP = 0x0101;
    private const uint WM_SYSKEYUP = 0x0105;
    private const nuint VK_SHIFT = 0x10;
    private const nuint VK_MENU = 0x12;

    [Fact]
    public void DeviceTextAlwaysPasses()
    {
        var credit = new TextCredit();
        Assert.True(credit.Allow(sentByAnotherThread: false, InputTrust.OriginHardware, now: 1_000));
        Assert.True(credit.Allow(sentByAnotherThread: false, InputTrust.OriginSystem, now: 1_000));
    }

    [Fact]
    public void KeyPressAdmitsOnlyItsOwnCharacters()
    {
        var credit = new TextCredit();
        credit.KeyFromDevice(WM_KEYDOWN, 0x41, now: 1_000);
        // characters translated from the key press may have no source of their own, and a surrogate pair counts as two
        Assert.True(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 1_005));
        Assert.True(credit.Allow(sentByAnotherThread: false, origin: null, now: 1_006));
        // a third character, posted by another program right after, is refused
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 1_007));
    }

    [Fact]
    public void CreditsExpireAndOnlyAltReleaseGrantsMore()
    {
        var credit = new TextCredit();
        credit.KeyFromDevice(WM_KEYDOWN, 0x41, now: 1_000);
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 1_000 + (long)TextCredit.Lifetime.TotalMilliseconds + 1));

        credit.KeyFromDevice(WM_KEYUP, VK_SHIFT, now: 5_000); // releasing Shift produces no character
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 5_001));

        credit.KeyFromDevice(WM_SYSKEYUP, VK_MENU, now: 6_000); // releasing Alt ends an Alt+number code
        Assert.True(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 6_001));
    }

    [Fact]
    public void TextFromAnotherProgramIsRefused()
    {
        var credit = new TextCredit();
        credit.KeyFromDevice(WM_KEYDOWN, 0x41, now: 1_000);
        // SendMessage, the route of WM_PASTE and a forged WM_CHAR, is refused even right after a real key press
        Assert.False(credit.Allow(sentByAnotherThread: true, InputTrust.OriginHardware, now: 1_001));
        // SendInput
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginInjected, now: 1_001));
        // PostMessage without a preceding device key press
        Assert.False(new TextCredit().Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 1_001));
        // an injected key press clears the credits, and a clock that runs backward grants none
        credit.KeyInjected();
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 1_002));
        credit.KeyFromDevice(WM_KEYDOWN, 0x41, now: 9_000);
        Assert.False(credit.Allow(sentByAnotherThread: false, InputTrust.OriginUnavailable, now: 8_000));
    }

    [Fact]
    public void ProtectedProcessCanBeTerminatedButNotRead()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(OperatingSystem.IsLinux(), ProcessHardening.IsSupported);
            return; // Linux: LinuxHardeningTests
        }

        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ping.exe"), "-n 30 127.0.0.1")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        };
        using Process child = Process.Start(psi)!;
        try
        {
            // Before protection, this test process (the same user) can read it.
            IntPtr before = OpenProcess(PROCESS_VM_READ, false, child.Id);
            Assert.NotEqual(IntPtr.Zero, before);
            CloseHandle(before);

            Assert.True(ProcessHardening.Protect(child.Handle), "SetKernelObjectSecurity failed: " + Marshal.GetLastWin32Error());
            if (DebugPrivilegeEnabled())
            {
                return; // the debug privilege opens any process regardless of its access list, so nothing can be observed
            }

            foreach (uint denied in new[] { PROCESS_VM_READ, PROCESS_VM_WRITE, PROCESS_VM_OPERATION, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, WRITE_DAC, PROCESS_SUSPEND_RESUME })
            {
                IntPtr h = OpenProcess(denied, false, child.Id);
                int error = Marshal.GetLastWin32Error();
                if (h != IntPtr.Zero)
                {
                    CloseHandle(h);
                }

                Assert.True(h == IntPtr.Zero, $"access 0x{denied:x} was still granted");
                Assert.Equal(5, error); // ERROR_ACCESS_DENIED
            }

            IntPtr query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, child.Id);
            Assert.NotEqual(IntPtr.Zero, query);
            CloseHandle(query);

            IntPtr end = OpenProcess(PROCESS_TERMINATE, false, child.Id);
            Assert.NotEqual(IntPtr.Zero, end);
            Assert.True(TerminateProcess(end, 0));
            CloseHandle(end);
            Assert.True(child.WaitForExit(10_000));
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
            }
        }
    }

    /// <summary>Returns whether this process has SeDebugPrivilege enabled, as some elevated or service contexts do.
    /// PrivilegeCheck needs an impersonation token, so the process token is duplicated into one first.</summary>
    private static bool DebugPrivilegeEnabled()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, out IntPtr token))
        {
            return false;
        }

        IntPtr impersonation = IntPtr.Zero;
        try
        {
            if (!DuplicateToken(token, SecurityImpersonation, out impersonation) || !LookupPrivilegeValueW(null, "SeDebugPrivilege", out long luid))
            {
                return false;
            }

            var set = new PRIVILEGE_SET { PrivilegeCount = 1, Control = 1, Luid = luid, Attributes = 0 };
            return PrivilegeCheck(impersonation, ref set, out bool enabled) && enabled;
        }
        finally
        {
            if (impersonation != IntPtr.Zero)
            {
                CloseHandle(impersonation);
            }

            CloseHandle(token);
        }
    }

    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const int SecurityImpersonation = 2;

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateToken(IntPtr token, int impersonationLevel, out IntPtr duplicate);

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PRIVILEGE_SET
    {
        public uint PrivilegeCount;
        public uint Control;
        public long Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PrivilegeCheck(IntPtr token, ref PRIVILEGE_SET privileges, [MarshalAs(UnmanagedType.Bool)] out bool result);

    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_CREATE_THREAD = 0x0002;
    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint PROCESS_VM_WRITE = 0x0020;
    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint WRITE_DAC = 0x00040000;
    private const uint SYNCHRONIZE = 0x00100000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
