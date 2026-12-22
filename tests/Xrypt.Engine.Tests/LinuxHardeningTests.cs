using System.Diagnostics;
using System.Text;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the parts of Enhanced Security on Linux that need neither a whole program (LinuxBrowserLinkProcessTests)
/// nor the real wallet backend (ClosedBackendTests).</summary>
public class LinuxHardeningTests
{
    [Fact]
    public void ArgumentsAndEnvironmentAreSplitWithEmptyOnesKept()
    {
        List<byte[]> parts = LinuxHardening.Split(Encoding.UTF8.GetBytes("a b\0\0\u00e9\0"));
        Assert.Equal(["a b\0", "\0", "\u00e9\0"], parts.Select(Encoding.UTF8.GetString));
        Assert.Equal(["cut\0"], LinuxHardening.Split("cut"u8.ToArray()).Select(Encoding.UTF8.GetString));
        Assert.Empty(LinuxHardening.Split([]));
    }

    [Fact]
    public void TheTracerIsReadAndAMissingLineIsNotTakenForNone()
    {
        Assert.Equal(0, LinuxHardening.TracerOf(["Name:\tx", "TracerPid:\t0"]));
        Assert.Equal(4321, LinuxHardening.TracerOf(["TracerPid:\t4321"]));
        Assert.Equal(-1, LinuxHardening.TracerOf(["Name:\tx"]));
        Assert.Equal(-1, LinuxHardening.TracerOf(["TracerPid:\tx"]));
    }

    /// <summary>A program that may be run and not read starts closed, one that may be read does not, and both are told
    /// apart. Root reads everything, so there the answer is no for both.</summary>
    [Fact]
    public async Task AProgramThatCannotBeReadStartsClosed()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        string dir = Directory.CreateTempSubdirectory("xrtclosed_").FullName;
        try
        {
            string script = Path.Combine(dir, "script");
            await File.WriteAllTextAsync(script, "#!/bin/sh\n");
            Assert.Null(ClosedBackend.Prepare(script, null)); // the interpreter has to read it
            Assert.Null(ClosedBackend.Prepare(Path.Combine(dir, "missing"), null));

            using ClosedBackend.Copies copies = ClosedBackend.Prepare("/bin/sleep", null)!;
            Assert.Equal(UnixFileMode.UserExecute, File.GetUnixFileMode(copies.Backend));
            Assert.Equal(Xrypt.Engine.Provisioning.ReleaseVerifier.Sha256Hex("/bin/sleep"), copies.BackendSha256);
            Assert.Equal(!Environment.IsPrivilegedProcess, await IsClosed(copies.Backend));
            Assert.False(await IsClosed("/bin/sleep"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    /// <summary>What a child inherits cannot be changed by anyone, not even with the descriptor, and other children do not get
    /// it.</summary>
    [Fact]
    public async Task ASealedFileIsHandedToOneChildAndNeverChanges()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using ClosedBackend.Copies copies = ClosedBackend.Prepare("/bin/cat", null)!;
        byte[] config = "rpc-login=a:b\n"u8.ToArray();
        string path = copies.AddConfig(config);
        Assert.All(config, b => Assert.Equal(0, b));
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.ThrowsAny<Exception>(() => File.WriteAllText(path, "rpc-login=c:d\n"));
        Assert.ThrowsAny<Exception>(() => File.AppendAllText(path, "more"));

        var psi = new ProcessStartInfo(copies.Backend) { ArgumentList = { path }, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        (Process child, ManualResetEventSlim? release) = await SessionSweeper.StartWithParentDeathSignalAsync(psi, "test", "cat", copies);
        using (child)
        {
            Assert.Equal("rpc-login=a:b\n", await child.StandardOutput.ReadToEndAsync());
            await child.WaitForExitAsync();
            release?.Set();
        }

        // Started after it, without the copies.
        using Process other = Process.Start(new ProcessStartInfo("/bin/cat", path) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true })!;
        Assert.Equal(string.Empty, await other.StandardOutput.ReadToEndAsync());
        await other.WaitForExitAsync();
        Assert.NotEqual(0, other.ExitCode);
    }

    private static async Task<bool> IsClosed(string program)
    {
        using Process child = Process.Start(new ProcessStartInfo(program, "60") { UseShellExecute = false })!;
        try
        {
            return await ClosedBackend.IsClosedOnceRunningAsync(child, program, CancellationToken.None);
        }
        finally
        {
            child.Kill();
            await child.WaitForExitAsync();
        }
    }
}
