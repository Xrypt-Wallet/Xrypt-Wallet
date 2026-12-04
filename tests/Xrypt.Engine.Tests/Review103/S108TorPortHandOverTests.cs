using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S1-08: the program held tor's ports until it called StartAsync, which then checked the binary, prepared the data
/// folder and wrote the configuration before tor ran, so the ports were free for all of that. The hand-over now runs
/// right before tor starts, and not at all when the start fails earlier.
/// </summary>
public sealed class S108TorPortHandOverTests
{
    [Fact]
    public async Task PortsAreGivenUpAfterThePreparationAndBeforeTorRuns()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        string dir = Directory.CreateTempSubdirectory("xrt-s108-").FullName;
        try
        {
            string tor = Path.Combine(dir, "tor");
            string ran = Path.Combine(dir, "ran");
            File.WriteAllText(tor, $"#!/bin/sh\ntouch '{ran}'\necho 'Nov 18 20:00:00.000 [notice] Bootstrapped 100% (done): Done'\nexec sleep 60\n");
            File.SetUnixFileMode(tor, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            string data = Path.Combine(dir, "data");
            await using var proc = new TorProcess(tor, data, isolatedPorts: new int[1]);

            bool? configWritten = null;
            bool? torHadRun = null;
            await proc.StartAsync(null, TimeSpan.FromSeconds(20), default, beforeSpawn: () =>
            {
                configWritten = File.Exists(Path.Combine(data, "torrc.empty"));
                torHadRun = File.Exists(ran);
            });

            Assert.True(configWritten);
            Assert.False(torHadRun);
            Assert.True(File.Exists(ran));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task AStartThatFailsFirstKeepsThePorts()
    {
        bool released = false;
        var proc = new TorProcess("relative/tor", Path.Combine(Path.GetTempPath(), "xrt-tor-data-" + Guid.NewGuid().ToString("N")));
        await Assert.ThrowsAnyAsync<Exception>(() => proc.StartAsync(null, TimeSpan.FromSeconds(5), default, beforeSpawn: () => released = true));
        Assert.False(released);
    }
}
