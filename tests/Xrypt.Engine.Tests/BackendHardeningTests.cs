using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers the owner check that runs before a seed is sent to the wallet-rpc port, without which a process that bound
/// the port first would receive restore_deterministic_wallet, plus the executable lookup and the stderr scrubber.
/// </summary>
public class PortOwnerCheckTests
{
    private static bool Supported => OperatingSystem.IsLinux() || OperatingSystem.IsWindows();

    [Fact]
    public void ListenerOwnedByGivenProcessIsRecognized()
    {
        if (!Supported)
        {
            return; // on macOS the check returns null (unknown) by design
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Assert.True(PortOwnerCheck.IsListenerOwnedBy(Environment.ProcessId, port));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void ListenerOwnedByAnotherProcessIsRejected()
    {
        if (!Supported)
        {
            return;
        }

        // A running process of this account (its fd table is readable without privileges) that does not hold the
        // socket, because .NET creates sockets as non-inheritable and the child never receives the listener.
        ProcessStartInfo psi = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe", "/c ping -n 30 127.0.0.1 > nul")
            : new ProcessStartInfo("sleep", "30");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using Process other = Process.Start(psi)!;
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Assert.False(PortOwnerCheck.IsListenerOwnedBy(other.Id, port));
        }
        finally
        {
            listener.Stop();
            try { other.Kill(entireProcessTree: true); } catch { /* already gone */ }
        }
    }

    [Fact]
    public void ExitedProcessOwnsNoListener()
    {
        if (!Supported)
        {
            return;
        }

        // In the hijack case the child lost the port and exited, and its missing /proc entry has to count as a
        // definite false rather than an unknown.
        ProcessStartInfo psi = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe", "/c exit 0")
            : new ProcessStartInfo("true");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        int exitedPid;
        using (Process p = Process.Start(psi)!)
        {
            p.WaitForExit();
            exitedPid = p.Id;
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Assert.False(PortOwnerCheck.IsListenerOwnedBy(exitedPid, port));
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void IsTrustedAcceptsOnlyDefiniteOwnership()
    {
        Assert.True(PortOwnerCheck.IsTrusted(true));
        Assert.False(PortOwnerCheck.IsTrusted(false));
        // An unknown result, which includes macOS where no check exists, fails closed on every platform.
        Assert.False(PortOwnerCheck.IsTrusted(null));
    }

    [Fact]
    public void NoListenerReportsFalse()
    {
        if (!Supported)
        {
            return;
        }

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        // A parallel test in this process may take the freed port, in which case fresh ports are tried.
        Assert.True(FreedPorts.HoldsForAFreedPort(port, p => PortOwnerCheck.IsListenerOwnedBy(Environment.ProcessId, p) == false));
    }
}

public class ExecutableLocatorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtlocator_").FullName;

    [Fact]
    public void FindOnPathUsesAbsoluteEntry()
    {
        string exe = Path.Combine(_dir, "fake-wallet-rpc");
        File.WriteAllText(exe, "");
        string path = string.Join(Path.PathSeparator, "/definitely/missing", "", $"\"{_dir}\"");

        Assert.Equal(exe, ExecutableLocator.FindOnPath("fake-wallet-rpc", path));
        Assert.Equal(exe, ExecutableLocator.FindOnPath("fake-wallet-rpc", Path.Combine(Path.GetDirectoryName(exe)!, "bin", ".."))); // the location check refuses ".."
    }

    [Fact]
    public void FindOnPathSkipsRelativeEntries()
    {
        // A relative PATH entry resolves against the current directory, which is the lookup the locator avoids for a
        // binary that handles keys.
        string name = $"xrt-relative-{Guid.NewGuid():N}";
        string inCwd = Path.Combine(Directory.GetCurrentDirectory(), name);
        File.WriteAllText(inCwd, ""); // the file is reachable through "."
        try
        {
            Assert.Null(ExecutableLocator.FindOnPath(name, "." + Path.PathSeparator + "bin")); // and is still not returned
        }
        finally
        {
            File.Delete(inCwd);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void FindOnPathWithEmptyPathReturnsNull(string? path) =>
        Assert.Null(ExecutableLocator.FindOnPath("monero-wallet-rpc", path));

    [Fact]
    public async Task EnsureLaunchableRejectsRelativeNameThatExists()
    {
        // Process.Start would resolve this name against the current directory.
        string name = $"xrt-planted-{Guid.NewGuid():N}";
        string inCwd = Path.Combine(Directory.GetCurrentDirectory(), name);
        File.WriteAllText(inCwd, "");
        try
        {
            var ex = Assert.Throws<FileNotFoundException>(() => ExecutableLocator.EnsureLaunchable(name));
            Assert.Contains("not a full path", ex.Message);
            Assert.Throws<FileNotFoundException>(() => ExecutableLocator.EnsureLaunchable(Path.Combine(".", name)));
            await Assert.ThrowsAsync<FileNotFoundException>(() => MoneroDiagnostics.ProbeWalletRpcAsync(name));
        }
        finally
        {
            File.Delete(inCwd);
        }
    }

    [Fact]
    public void EnsureLaunchableAcceptsExistingFullPath()
    {
        string exe = Path.Combine(_dir, "fake-wallet-rpc");
        File.WriteAllText(exe, "");
        ExecutableLocator.EnsureLaunchable(exe); // does not throw
        Assert.Throws<FileNotFoundException>(() => ExecutableLocator.EnsureLaunchable(exe + "-missing"));
        Assert.Throws<FileNotFoundException>(() => ExecutableLocator.EnsureLaunchable("  "));
    }

    [Fact]
    public void ResolveConfiguredLooksUpBareNamesOnly()
    {
        string exe = Path.Combine(_dir, "fake-wallet-rpc");
        File.WriteAllText(exe, "");

        Assert.Equal(exe, ExecutableLocator.ResolveConfigured(" fake-wallet-rpc ", _dir));
        Assert.Equal(exe, ExecutableLocator.ResolveConfigured($"\"{exe}\"", null));
        Assert.Equal("bin/fake-wallet-rpc", ExecutableLocator.ResolveConfigured("bin/fake-wallet-rpc", _dir));
        Assert.Equal("not-on-path", ExecutableLocator.ResolveConfigured("not-on-path", _dir));
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* temp cleanup only */ }
    }
}

public class StderrScrubTests
{
    [Fact]
    public void ScrubLineMasksAddressesAndKeyHex()
    {
        string address = "4" + new string('A', 94);
        string key = new('a', 64);
        string line = $"W wallet {address} key {key} done";

        string scrubbed = MoneroProcessManager.ScrubLine(line);

        Assert.DoesNotContain(address, scrubbed);
        Assert.DoesNotContain(key, scrubbed);
        Assert.Contains("done", scrubbed);
    }
}
