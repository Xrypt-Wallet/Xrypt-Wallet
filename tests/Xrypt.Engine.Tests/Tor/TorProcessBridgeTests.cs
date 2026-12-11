using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tests.Provisioning;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Starts a shell script that stands in for tor (as <see cref="TorProcessTests.EveryWalletPortIsHandedToTor"/> does) to
/// check where the bridges go: into the <c>-f</c> file, never onto the command line, with tor running in its own folder
/// when a transport is in use, the file emptied on a start without bridges, the install checked again at every start,
/// and nothing about a bridge kept from tor's output.
/// </summary>
[Collection(PinPolicyCollection.Name)]
public sealed class TorProcessBridgeTests : IDisposable
{
    private const string Fp = "D9A82D2F9C2F65A18407B1D2B764F130847F8B5D";
    private const string Cert = "bjRaMrr1BRiAW8IE9U5z27fQaYgOhX1UCmOpg2pFpoMvo6ZgQMzLsaTzzQNTlm7hNcb+Sg";

    // By its physical path: on macOS the temporary folder is under /var, a link to /private/var, and the stand-in
    // reports its working directory with every link resolved.
    private readonly string _dir = Physical(Directory.CreateTempSubdirectory("xrt-torbridge-").FullName);

    private static string Physical(string path)
    {
        string result = Path.GetPathRoot(path)!;
        foreach (string part in path[result.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            string next = Path.Combine(result, part);
            result = new DirectoryInfo(next).ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? next;
        }

        return result;
    }

    private string Out => Path.Combine(_dir, "out");

    private string Data => Path.Combine(_dir, "data");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    /// <summary>A tor that records its arguments, its working directory and the file given as -f, then reports itself
    /// connected. It writes outside its own folder, which an install's check would otherwise count as a planted file.</summary>
    private string RecordingTor() =>
        "#!/bin/sh\n" +
        $"out='{Out}'\n" +
        "printf '%s\\n' \"$@\" > \"$out/args.txt\"\n" +
        "pwd -P > \"$out/cwd.txt\"\n" +
        "prev=''\n" +
        "for a in \"$@\"; do\n" +
        "  if [ \"$prev\" = \"-f\" ]; then cat \"$a\" > \"$out/torrc.seen\"; fi\n" +
        "  prev=\"$a\"\n" +
        "done\n" +
        "echo 'Nov 18 20:00:00.000 [notice] Bootstrapped 100% (done): Done'\n" +
        "exec sleep 60\n";

    private static void Executable(string path, string content)
    {
        File.WriteAllText(path, content);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private static string Hex(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    /// <summary>Lays out an install as the installer leaves it: tor, the transports and an install.json that records
    /// them, under a registered install folder.</summary>
    private string ManagedTor(string script)
    {
        string root = Path.Combine(_dir, "install");
        string version = Directory.CreateDirectory(Path.Combine(root, "v" + RealPtConfig.Version)).FullName;
        string tor = Path.Combine(version, "tor");
        Executable(tor, script);
        string transports = Directory.CreateDirectory(Path.Combine(version, TorTransports.FolderName)).FullName;
        string lyrebird = Path.Combine(transports, "lyrebird");
        Executable(lyrebird, "#!/bin/sh\necho 'lyrebird 0.10.0'\n");
        string config = Path.Combine(transports, TorTransports.ConfigName);
        File.WriteAllText(config, RealPtConfig.Linux);
        File.WriteAllText(Path.Combine(version, "install.json"),
            "{\"torSha256\":\"" + Hex(tor) + "\",\"transports\":{\"lyrebird\":\"" + Hex(lyrebird) + "\",\"pt_config.json\":\"" + Hex(config) + "\"}}");
        TorInstaller.RegisterManagedRoot(root);
        return tor;
    }

    [Fact]
    public async Task TheBridgesGoInTheFileAndNeverOnTheCommandLine()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        Directory.CreateDirectory(Out);
        string tor = Path.Combine(_dir, "tor");
        Executable(tor, RecordingTor());
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Custom, ["192.0.2.31:9001 " + Fp, "[2001:db8::7]:443"], tor)!;

        await using (var proc = new TorProcess(tor, Data))
        {
            await proc.StartAsync(null, TimeSpan.FromSeconds(20), default, bridges: config);
        }

        string[] args = File.ReadAllLines(Path.Combine(Out, "args.txt"));
        int f = Array.IndexOf(args, "-f");
        Assert.Equal(Path.Combine(Data, "torrc"), args[f + 1]);
        Assert.Equal(Path.Combine(Data, "torrc.empty"), args[Array.IndexOf(args, "--defaults-torrc") + 1]);
        Assert.DoesNotContain(args, a => a.Contains("192.0.2.31", StringComparison.Ordinal) || a.Contains("2001:db8", StringComparison.Ordinal)
                                         || a.Contains(Fp, StringComparison.Ordinal) || a.Contains("UseBridges", StringComparison.OrdinalIgnoreCase)
                                         || a.StartsWith("Bridge", StringComparison.OrdinalIgnoreCase) || a.StartsWith("--Bridge", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(config.Torrc(windows: false), File.ReadAllText(Path.Combine(Out, "torrc.seen")));
        Assert.Equal(Data, File.ReadAllText(Path.Combine(Out, "cwd.txt")).Trim()); // no transport, so the data folder as before
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(Data, "torrc")));

        // The next start without bridges rewrites the file empty.
        await using (var again = new TorProcess(tor, Data))
        {
            await again.StartAsync(null, TimeSpan.FromSeconds(20), default);
        }

        Assert.Equal(0, new FileInfo(Path.Combine(Data, "torrc")).Length);
        Assert.Equal(string.Empty, File.ReadAllText(Path.Combine(Out, "torrc.seen")));
    }

    [Fact]
    public async Task WithATransportTorRunsInItsOwnFolderAndTheInstallIsCheckedAgain()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        Directory.CreateDirectory(Out);
        string tor = ManagedTor(RecordingTor());
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, null, tor)!;
        Assert.True(config.UsesTransports);

        await using (var proc = new TorProcess(tor, Data))
        {
            await proc.StartAsync(null, TimeSpan.FromSeconds(20), default, bridges: config);
        }

        string seen = File.ReadAllText(Path.Combine(Out, "torrc.seen"));
        Assert.StartsWith("UseBridges 1\nClientTransportPlugin obfs4 exec ./pluggable_transports/lyrebird\n", seen, StringComparison.Ordinal);
        Assert.Equal(7, seen.Split('\n').Count(l => l.StartsWith("Bridge obfs4 ", StringComparison.Ordinal)));
        Assert.Equal(Path.GetDirectoryName(tor), File.ReadAllText(Path.Combine(Out, "cwd.txt")).Trim());

        // lyrebird changes after the bridges were resolved: the start is refused, and tor never runs.
        File.Delete(Path.Combine(Out, "args.txt"));
        string lyrebird = Path.Combine(Path.GetDirectoryName(tor)!, TorTransports.FolderName, "lyrebird");
        Executable(lyrebird, "#!/bin/sh\necho 'something else'\n");
        await using var refused = new TorProcess(tor, Data);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => refused.StartAsync(null, TimeSpan.FromSeconds(20), default, bridges: config));
        Assert.Contains("no longer matches what Xrypt installed", ex.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(Out, "args.txt")));
        Assert.Null(TorInstaller.TransportsFor(tor));
    }

    [Fact]
    public async Task NothingAboutABridgeIsKeptFromTorsOutput()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in is a shell script
        }

        string tor = Path.Combine(_dir, "tor");
        Executable(tor,
            "#!/bin/sh\n" +
            "echo 'Nov 18 20:00:00.000 [notice] Bootstrapped 1% (conn_pt): Connecting to pluggable transport'\n" +
            $"echo \"Nov 18 20:00:01.000 [notice] new bridge descriptor 'nick' (fresh): \\${Fp}~nick [1ZYB] at 37.218.245.14\"\n" +
            $"echo 'Nov 18 20:00:02.000 [warn] Proxy Client: unable to connect OR connection (handshaking (proxy)) with 37.218.245.14:38224 ID=<none> RSA_ID={Fp} cert={Cert}'\n" +
            "echo 'Nov 18 20:00:03.000 [warn] Managed proxy \"./pluggable_transports/lyrebird\": dial [2001:db8::5]:443 url=https://bridge.example.org/secret'\n" +
            $"echo 'Nov 18 20:00:04.000 [err] Bridge line obfs4 37.218.245.14:38224 {Fp} cert={Cert} is not valid.'\n" +
            "sleep 2\nexit 1\n");
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Custom, ["192.0.2.31:9001"], tor)!;

        await using var proc = new TorProcess(tor, Data);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => proc.StartAsync(null, TimeSpan.FromSeconds(20), default, bridges: config));
        Assert.Equal("Tor stopped with an error: [err] Bridge line obfs4 [bridge] [bridge] [bridge] is not valid.", ex.Message);

        string kept = string.Join("\n", proc.KeptLinesForTesting);
        Assert.Contains("descriptor '[bridge]' (fresh): [bridge] [1ZYB] at [bridge]", kept, StringComparison.Ordinal);
        Assert.Contains("Managed proxy \"./pluggable_transports/lyrebird\": dial [bridge] [bridge]", kept, StringComparison.Ordinal);
        foreach (string secret in new[] { "37.218.245.14", Fp, Cert[..20], "nick", "2001:db8", "bridge.example.org" })
        {
            Assert.DoesNotContain(secret, kept, StringComparison.Ordinal);
        }

        Assert.Contains("Nov 18 20:00:00.000 [notice] Bootstrapped 1% (conn_pt): Connecting to pluggable transport", kept, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Nov 18 20:00:00.000 [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors", null)]
    [InlineData("Nov 18 20:00:00.000 [warn] at 192.0.2.4:443 and 192.0.2.5", "Nov 18 20:00:00.000 [warn] at [bridge] and [bridge]")]
    [InlineData("[notice] with [2001:db8::1]:9001 and 2001:db8::2 and fe80:0:0:0:0:0:0:1", "[notice] with [bridge] and [bridge] and [bridge]")]
    [InlineData("[warn] $" + Fp + "~relay and " + Fp, "[warn] [bridge] and [bridge]")]
    [InlineData("[warn] fronts=a.example,b.example ice=stun:x:3478 fingerprint=" + Fp + " https://x.example/y", "[warn] [bridge] [bridge] [bridge] [bridge]")]
    public void TheScrubberLeavesTheRestOfTheLine(string line, string? expected) =>
        Assert.Equal(expected ?? line, TorProcess.ScrubBridges(line));
}
