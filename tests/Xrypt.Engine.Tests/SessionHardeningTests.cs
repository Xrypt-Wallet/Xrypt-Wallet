using System.Diagnostics;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that a PID recorded for the wallet backend session is matched to the process it named.</summary>
public sealed class SessionHardeningTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtsession_").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    // A recorded PID has to be the process it named.

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private Process StartNamedSleeper()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_dir, "bin" + Guid.NewGuid().ToString("N")[..6])).FullName;
        string copy = Path.Combine(folder, "monero-wallet-sleeper");
        File.Copy(File.Exists("/bin/sleep") ? "/bin/sleep" : "/usr/bin/sleep", copy);
        File.SetUnixFileMode(copy, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var psi = new ProcessStartInfo(copy) { UseShellExecute = false };
        psi.ArgumentList.Add("60");

        // A freshly written file cannot be executed while a process another test is starting still holds it open
        // between fork and exec ("Text file busy"); the condition clears after a moment.
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                return Process.Start(psi)!;
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == TextFileBusy && attempt < 40)
            {
                Thread.Sleep(25);
            }
        }
    }

    private const int TextFileBusy = 26; // ETXTBSY, Linux and macOS

    private string SessionWith(Process child, string startField)
    {
        string session = Directory.CreateDirectory(Path.Combine(_dir, "session" + child.Id)).FullName;
        // The recorded program PID belongs to no process, so the program is gone and the folder is an orphan.
        File.WriteAllText(Path.Combine(session, SessionSweeper.PidFileName), $"app=4194000 child={child.Id}{startField}\n");
        return session;
    }

    [Fact]
    public void OrphanChildIsStoppedOnlyOnRecordedStart()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using Process wrongStart = StartNamedSleeper();
        using Process rightStart = StartNamedSleeper();
        try
        {
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(SessionWith(wrongStart, " start=123456")));
            Assert.False(wrongStart.WaitForExit(500)); // a reused PID, so the current holder is left alone

            string recorded = SessionSweeper.PidFileContents(4194000, rightStart);
            Assert.Contains("start=", recorded);
            string session = Directory.CreateDirectory(Path.Combine(_dir, "session-right")).FullName;
            File.WriteAllText(Path.Combine(session, SessionSweeper.PidFileName), recorded);
            Assert.Equal(SessionSweeper.SessionState.Orphaned, SessionSweeper.Inspect(session));
            Assert.True(rightStart.WaitForExit(5000)); // the recorded child is stopped
        }
        finally
        {
            foreach (Process p in new[] { wrongStart, rightStart })
            {
                try { if (!p.HasExited) { p.Kill(); } } catch (InvalidOperationException) { }
            }
        }
    }
}
