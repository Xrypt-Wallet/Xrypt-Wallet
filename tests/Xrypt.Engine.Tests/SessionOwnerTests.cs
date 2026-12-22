using System.Diagnostics;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks how the startup sweep decides whether the program that created a session folder still runs. Other hosts of
/// this library (a test run, another tool) have their own process names, so the decision cannot rest on comparing
/// names with the caller; a wrong "gone" would make the sweep kill their running wallet-rpc.
/// </summary>
public sealed class SessionOwnerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtowner_").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static Process Idle() =>
        Process.Start(OperatingSystem.IsWindows()
            ? new ProcessStartInfo("ping", "-n 120 127.0.0.1") { CreateNoWindow = true, RedirectStandardOutput = true }
            : new ProcessStartInfo("sleep", "120"))!;

    private string Session(string record)
    {
        string session = Directory.CreateDirectory(Path.Combine(_dir, "xrypt_" + Guid.NewGuid().ToString("N")[..8])).FullName;
        File.WriteAllText(Path.Combine(session, SessionSweeper.PidFileName), record);
        return session;
    }

    private static long StartOf(Process p) => new DateTimeOffset(p.StartTime.ToUniversalTime()).ToUnixTimeSeconds();

    [Fact]
    public void OwnerWithOtherNameMatchesByStartTime()
    {
        using Process other = Idle();
        try
        {
            Assert.NotEqual(Process.GetCurrentProcess().ProcessName, other.ProcessName);
            string session = Session($"app={other.Id} appstart={StartOf(other)} child=1\n");
            Assert.Equal(SessionSweeper.SessionState.OwnerAlive, SessionSweeper.Inspect(session));
        }
        finally
        {
            other.Kill();
        }
    }

    [Fact]
    public void ReusedPidIsNotOwner()
    {
        using Process other = Idle();
        try
        {
            string session = Session($"app={other.Id} appstart={StartOf(other) - 3600} child=1\n");
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
        }
        finally
        {
            other.Kill();
        }
    }

    [Fact]
    public void ExitedOwnerIsGone()
    {
        using Process other = Idle();
        long start = StartOf(other);
        int pid = other.Id;
        other.Kill();
        other.WaitForExit(5000);

        string session = Session($"app={pid} appstart={start} child=1\n");
        Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
    }

    [Fact]
    public void OwnRecordIncludesStartAndReadsAlive()
    {
        using Process self = Process.GetCurrentProcess();
        string record = SessionSweeper.PidFileContents(Environment.ProcessId, self);
        Assert.Contains(" appstart=", record, StringComparison.Ordinal); // the start time of this program
        Assert.Contains(" start=", record, StringComparison.Ordinal); // the start time of the child
        Assert.Equal(SessionSweeper.SessionState.OwnerAlive, SessionSweeper.Inspect(Session(record)));
    }

    /// <summary>After the clock is set, a start time read from it differs, and the mark of the kernel still tells the same
    /// program from another one with its PID.</summary>
    [Fact]
    public void OnLinuxASetClockDoesNotMakeARunningOwnerLookGone()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using Process other = Idle();
        try
        {
            string mark = SessionSweeper.KernelStart(other.Id)!;
            string anotherBoot = Guid.NewGuid() + mark[mark.IndexOf('/')..];
            Assert.Equal(SessionSweeper.SessionState.OwnerAlive,
                SessionSweeper.Inspect(Session($"app={other.Id} appstart={StartOf(other) - 3600} child=1 appkernel={mark}\n")));
            Assert.Equal(SessionSweeper.SessionState.Orphaned,
                SessionSweeper.Inspect(Session($"app={other.Id} appstart={StartOf(other)} child=1 appkernel={mark}0\n")));
            Assert.Equal(SessionSweeper.SessionState.Orphaned,
                SessionSweeper.Inspect(Session($"app={other.Id} appstart={StartOf(other)} child=1 appkernel={anotherBoot}\n")));
            Assert.Contains($" appkernel={SessionSweeper.KernelStart(Environment.ProcessId)} childkernel={mark}\n",
                SessionSweeper.PidFileContents(Environment.ProcessId, other), StringComparison.Ordinal);
        }
        finally
        {
            other.Kill();
        }
    }

    /// <summary>A backend started closed runs from memory, and its name is a number. When its program is gone it is still
    /// ended, but only by the start mark recorded for it.</summary>
    [Fact]
    public void OnLinuxAnOrphanedClosedBackendIsEnded()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using Xrypt.Engine.Rpc.ClosedBackend.Copies sleep = ClosedBackend.Prepare("/bin/sleep", null)!;
        using Process backend = Process.Start(new ProcessStartInfo(sleep.Backend, "120"))!;
        try
        {
            SpinWait.SpinUntil(() => backend.ProcessName.All(char.IsAsciiDigit), 5000);
            Assert.True(backend.ProcessName.All(char.IsAsciiDigit), backend.ProcessName);
            string mark = SessionSweeper.KernelStart(backend.Id)!;
            long ticks = backend.StartTime.ToUniversalTime().Ticks;
            Assert.Equal(SessionSweeper.SessionState.Orphaned,
                SessionSweeper.Inspect(Session($"app=999999999 appstart=1 child={backend.Id} start={ticks} appkernel=x/1 childkernel={mark}0\n")));
            Assert.False(backend.HasExited); // another process with its PID
            Assert.Equal(SessionSweeper.SessionState.Orphaned,
                SessionSweeper.Inspect(Session($"app=999999999 appstart=1 child={backend.Id} start={ticks} appkernel=x/1 childkernel={mark}\n")));
            Assert.True(backend.WaitForExit(5000));
        }
        finally
        {
            if (!backend.HasExited)
            {
                backend.Kill();
            }
        }
    }

    [Fact]
    public void RecordWithoutStartFallsBackToName()
    {
        using Process other = Idle();
        try
        {
            // A record without a start time is judged by name.
            string session = Session($"app={other.Id} child=1\n");
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
        }
        finally
        {
            other.Kill();
        }
    }
}
