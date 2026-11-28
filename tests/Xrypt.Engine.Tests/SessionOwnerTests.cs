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
