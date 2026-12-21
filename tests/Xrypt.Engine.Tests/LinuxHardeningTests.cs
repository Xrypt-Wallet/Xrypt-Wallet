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
            Assert.Null(ClosedBackend.Prepare(script, null, dir)); // the interpreter has to read it
            Assert.Null(ClosedBackend.Prepare(Path.Combine(dir, "missing"), null, dir));

            ClosedBackend.Copies copies = ClosedBackend.Prepare("/bin/sleep", null, dir)!;
            Assert.Equal(UnixFileMode.UserExecute, File.GetUnixFileMode(copies.Backend));
            Assert.Equal(!Environment.IsPrivilegedProcess, await IsClosed(copies.Backend));
            Assert.False(await IsClosed("/bin/sleep"));

            ClosedBackend.Remove(copies.Folder);
            Assert.False(Directory.Exists(copies.Folder));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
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
