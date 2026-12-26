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

    [Theory]
    [InlineData("         0          0 4294967295\n", true)]
    [InlineData("0 0 4294967294\n", false)]
    [InlineData("0 0 4294967295\n1 1 1\n", false)]
    [InlineData("0 100000 65536\n", false)]
    [InlineData("", false)] // nobody wrote a map yet
    public void OnlyTheFirstNamespaceMapsEveryIdToItself(string map, bool first) => Assert.Equal(first, LinuxHardening.IsFirstNamespace(map));

    /// <summary>65534 stands for an account the namespace does not map.</summary>
    [Theory]
    [InlineData(1000u, 1000u, false)] // a sandbox, and a container that keeps the user's id
    [InlineData(0u, 0u, false)]       // a rootless container: the user is root inside
    [InlineData(0u, 1000u, false)]    // another account of the same container
    [InlineData(65534u, 1000u, true)] // made by root of the system, which is not mapped (LXD)
    [InlineData(65534u, 0u, true)]
    [InlineData(65534u, 65534u, false)] // this account is not mapped either, so nothing can be told
    public void ANamespaceBelongsToAnAccountUnlessItsOwnerIsNotMapped(uint owner, uint self, bool root)
    {
        Assert.Equal(root ? NamespaceOwner.Root : NamespaceOwner.Account, LinuxHardening.OwnerOf(owner, 65534, self));
        Assert.Equal(NamespaceOwner.Unknown, LinuxHardening.OwnerOf(null, 65534, self));
    }

    /// <summary>A program counts as closed only when the kernel took the mark and it is certain that nobody outside its namespace
    /// has a way in. An owner that could not be read is no certainty.</summary>
    [Fact]
    public void OnlyAMarkedProgramInANamespaceOfRootCountsAsClosed()
    {
        Assert.True(ProcessHardening.KeepsOthersOut(marked: true, NamespaceOwner.Root));
        foreach (NamespaceOwner owner in (NamespaceOwner[])[NamespaceOwner.Account, NamespaceOwner.Unknown])
        {
            Assert.False(ProcessHardening.KeepsOthersOut(marked: true, owner));
        }

        Assert.All(Enum.GetValues<NamespaceOwner>(), owner => Assert.False(ProcessHardening.KeepsOthersOut(marked: false, owner)));
    }

    [Theory]
    [InlineData("rw", false)]
    [InlineData("rw,hidepid=0", false)]
    [InlineData("rw,hidepid=off", false)]
    [InlineData("rw,hidepid=2", true)]
    [InlineData("rw,gid=5,hidepid=noaccess", true)]
    [InlineData("rw,hidepid=invisible", true)]
    [InlineData("rw,hidepid=ptraceable", true)]
    public void AProcThatHidesProcessesIsRecognized(string options, bool hides)
    {
        string plain = "114 82 0:61 / /proc rw,nosuid shared:16 - proc proc rw";
        string mount = "553 531 0:81 / /proc rw,relatime - proc proc " + options;
        Assert.Equal(hides, LinuxHardening.HidesProcesses([plain, mount])); // the last one is what programs see
        Assert.False(LinuxHardening.HidesProcesses([mount, plain]));
        Assert.False(LinuxHardening.HidesProcesses([plain, mount.Replace(" /proc ", " /elsewhere ", StringComparison.Ordinal)]));
        Assert.False(LinuxHardening.HidesProcesses([plain, "", "x - y"]));
    }

    /// <summary>What got into the start before this one may have opened the process to every program, so nothing comes before
    /// that is taken back. LinuxBrowserLinkProcessTests checks that it works.</summary>
    [Fact]
    public void TheProgramTakesTracingBackBeforeItDoesAnythingElse()
    {
        string root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Xrypt.sln")))
        {
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
        }

        string first = File.ReadLines(Path.Combine(root, "src", "Xrypt.App", "Program.cs")).Select(line => line.Trim())
            .SkipWhile(line => line != "public static int Main(string[] args)").Skip(1)
            .First(line => line.Length > 0 && line != "{" && !line.StartsWith("//", StringComparison.Ordinal));
        Assert.Equal("ProcessHardening.TakeBackTracing();", first);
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
            return await ClosedBackend.LookOnceRunningAsync(child, program, CancellationToken.None) == BackendAccess.Closed;
        }
        finally
        {
            child.Kill();
            await child.WaitForExitAsync();
        }
    }
}
