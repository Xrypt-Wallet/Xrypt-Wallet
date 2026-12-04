using System.Diagnostics;
using Xrypt.Engine.Memory;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Runs the tests that change process-wide state (the core limit) one at a time and
/// apart from every other test, which may read /proc/self meanwhile.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ProcessStateCollection
{
    public const string Name = "Process state";
}

/// <summary>M1-02 and OX1-08: the call behind <see cref="CrashDumps.Suppress"/> takes effect, a program started
/// afterwards inherits the core limit, and the process stays dumpable. Each test puts the process back as it found it.</summary>
[Collection(ProcessStateCollection.Name)]
public class M102CrashDumpTests
{
    [Fact]
    public void CoreLimitIsSetAndInheritedByChildren()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
        {
            Assert.True(CrashDumps.Suppress()); // nothing to do elsewhere
            return;
        }

        (ulong soft, ulong hard) = CrashDumps.CoreLimit() ?? throw new Xunit.Sdk.XunitException("getrlimit failed");
        try
        {
            Assert.True(CrashDumps.SetCoreLimit(0, hard)); // the hard limit stays, so the test can undo it
            Assert.Equal((0UL, hard), CrashDumps.CoreLimit());

            var start = new ProcessStartInfo("/bin/sh") { UseShellExecute = false, RedirectStandardOutput = true };
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add("ulimit -c");
            using Process child = Process.Start(start)!;
            string output = child.StandardOutput.ReadToEnd().Trim();
            Assert.True(child.WaitForExit(10_000));
            Assert.Equal("0", output); // what monero-wallet-rpc and tor are started with
        }
        finally
        {
            _ = CrashDumps.SetCoreLimit(soft, hard);
        }

        Assert.Equal((soft, hard), CrashDumps.CoreLimit());
    }

    [Fact]
    public void ProcessIsNeverMadeNonDumpable()
    {
        // OX1-08 rework: a non-dumpable process has its /proc files left to root, and xdg-desktop-portal, which
        // opens /proc/<pid>/root to identify a caller, then refuses every file dialog. Nothing in CrashDumps may
        // change the flag again.
        Assert.DoesNotContain(
            typeof(CrashDumps).GetMethods(System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic),
            m => m.Name is "prctl" or "SetDumpable");
        if (OperatingSystem.IsLinux())
        {
            Assert.True(Directory.Exists("/proc/self/root/")); // what the portal opens
        }
    }
}
