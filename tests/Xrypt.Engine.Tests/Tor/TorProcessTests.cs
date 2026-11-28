using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>Covers reading tor's log for bootstrap progress and for refusals by the OS itself.</summary>
public sealed class TorProcessTests
{
    [Theory]
    [InlineData("Oct 08 00:46:01.000 [notice] Bootstrapped 0% (starting): Starting", 0, "Starting")]
    [InlineData("Oct 08 00:46:03.000 [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors", 45, "Loading relay descriptors")]
    [InlineData("Oct 08 00:46:09.000 [notice] Bootstrapped 100% (done): Done", 100, "Done")]
    [InlineData("May 01 10:00:00.000 [notice] Bootstrapped 80%: Connecting to the Tor network", 80, "Connecting to the Tor network")]
    public void ReadsBootstrapProgress(string line, int percent, string summary)
    {
        TorBootstrap? step = TorProcess.ParseBootstrap(line);
        Assert.NotNull(step);
        Assert.Equal(percent, step.Percent);
        Assert.Equal(summary, step.Summary);
    }

    [Fact]
    public void TheEmptyTorrcIsWrittenEmptyOnEveryStart()
    {
        string dir = Directory.CreateTempSubdirectory("xrt-torrc-").FullName;
        try
        {
            // Leftover lines would be read as this tor's own configuration, here a listener on the network.
            string path = Path.Combine(dir, "torrc.empty");
            File.WriteAllText(path, "SocksPort 0.0.0.0:9050\n");
            Assert.Equal(path, TorProcess.WriteEmptyConfig(dir));
            Assert.Equal(0, new FileInfo(path).Length);

            File.Delete(path);
            TorProcess.WriteEmptyConfig(dir);
            Assert.Equal(0, new FileInfo(path).Length);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData("Oct 08 00:46:01.000 [notice] Opening Socks listener on 127.0.0.1:57396")]
    [InlineData("Bootstrapped 450% (nonsense): no")]
    [InlineData("")]
    public void OtherLinesAreNotProgress(string line) => Assert.Null(TorProcess.ParseBootstrap(line));

    [Fact]
    public void AFirewallRefusalIsRecognized()
    {
        const string blocked = "Oct 08 00:47:12.000 [warn] Problem bootstrapping. Stuck at 0% (starting): Starting. " +
                               "(Permission denied [WSAEACCES ]; RESOURCELIMIT; count 18; recommendation warn; host D00E at 204.8.96.180:446)";
        const string slow = "Oct 08 00:47:12.000 [warn] Problem bootstrapping. Stuck at 14% (handshake): Handshaking with a relay. " +
                            "(Connection timed out; TIMEOUT; count 2; recommendation warn; host 6F09 at 64.65.62.59:443)";

        Assert.True(TorProcess.IsConnectRefusedLocally(blocked));
        Assert.False(TorProcess.IsConnectRefusedLocally(slow));
        Assert.True(TorProcess.RefusalsBeforeGivingUp > 1); // one refusal may be a relay, several point to the OS
    }

    [Fact]
    public void TheSocksAddressIsLoopbackOnAPortChosenOnce()
    {
        var proc = new TorProcess(Path.Combine(Path.GetTempPath(), "no-tor-here"), Path.Combine(Path.GetTempPath(), "xrt-tor-data"), socksPort: 9311);
        Assert.Equal("127.0.0.1:9311", proc.SocksAddress);
        Assert.Equal("127.0.0.1:9311 IsolateDestAddr", TorProcess.DefaultSocksPortArg(proc.SocksAddress));

        var picked = new TorProcess(Path.Combine(Path.GetTempPath(), "no-tor-here"), Path.Combine(Path.GetTempPath(), "xrt-tor-data"));
        Assert.InRange(picked.SocksPort, 1, 65535);
        Assert.StartsWith("127.0.0.1:", picked.SocksAddress, StringComparison.Ordinal);
    }

    [Fact]
    public void EachWalletPortIsItsOwnAndKeptForTheRun()
    {
        string data = Path.Combine(Path.GetTempPath(), "xrt-tor-data");
        var proc = new TorProcess(Path.Combine(Path.GetTempPath(), "no-tor-here"), data, socksPort: 9311, isolatedPorts: new int[8]);
        Assert.Equal(8, proc.IsolatedPorts.Count);
        Assert.Equal(8, proc.IsolatedPorts.Distinct().Count());
        Assert.DoesNotContain(9311, proc.IsolatedPorts);
        Assert.All(proc.IsolatedPorts, p => Assert.InRange(p, 1, 65535));

        var again = new TorProcess(Path.Combine(Path.GetTempPath(), "no-tor-here"), data, socksPort: 9311, isolatedPorts: proc.IsolatedPorts);
        Assert.Equal(proc.IsolatedPorts, again.IsolatedPorts);
    }

    /// <summary>Checks that tor receives every port as its own --SocksPort, all of which tor keeps. A shell script
    /// stands in for tor and records its arguments.</summary>
    [Fact]
    public async Task EveryWalletPortIsHandedToTor()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        string dir = Path.Combine(Path.GetTempPath(), "xrt-faketor-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string tor = Path.Combine(dir, "tor");
            File.WriteAllText(tor, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$(dirname \"$0\")/args.txt\"\n" +
                                   "echo 'Nov 18 20:00:00.000 [notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n");
            File.SetUnixFileMode(tor, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            await using var proc = new TorProcess(tor, Path.Combine(dir, "data"), isolatedPorts: new int[3]);
            await proc.StartAsync(null, TimeSpan.FromSeconds(20), default);

            string[] args = File.ReadAllLines(Path.Combine(dir, "args.txt"));
            string[] socks = [.. args.Select((arg, i) => (arg, i)).Where(x => x.arg == "--SocksPort").Select(x => args[x.i + 1])];
            Assert.Equal([proc.SocksAddress + " IsolateDestAddr", .. proc.IsolatedPorts.Select(p => "127.0.0.1:" + p)], socks);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task AMissingBinaryFailsBeforeAnythingStarts()
    {
        var proc = new TorProcess("relative/tor", Path.Combine(Path.GetTempPath(), "xrt-tor-data-" + Guid.NewGuid().ToString("N")));
        await Assert.ThrowsAnyAsync<Exception>(() => proc.StartAsync(null, TimeSpan.FromSeconds(5), default));
        Assert.True(proc.HasExited);
    }
}
