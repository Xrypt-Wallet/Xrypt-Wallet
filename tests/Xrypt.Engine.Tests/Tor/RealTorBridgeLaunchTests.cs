using System.Diagnostics;
using System.Text.Json;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tests.Provisioning;
using Xrypt.Engine.Tor;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Installs the current Tor Expert Bundle from torproject.org with <see cref="TorInstaller"/> and runs its tor with a
/// generated torrc, which proves on the system the tests run on that tor finds lyrebird through the relative path from
/// its own folder, also under a path with a space. They need the network, so they run only with XRYPT_REAL_TOR=1 (the
/// unit job of CI on Linux and Windows sets it); otherwise each returns at once. The bridge used is a built-in obfs4 line
/// with its address changed to a documentation address, so nothing connects to a real bridge.
/// </summary>
[Collection(PinPolicyCollection.Name)]
public sealed class RealTorBridgeLaunchTests
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static InstalledTor? _installed;

    internal static bool Enabled => Environment.GetEnvironmentVariable("XRYPT_REAL_TOR") == "1";

    /// <summary>Installs the bundle once for every test of the run, into a temporary folder whose path holds a space.</summary>
    internal static async Task<InstalledTor> InstallOnceAsync()
    {
        await Gate.WaitAsync();
        try
        {
            if (_installed is null)
            {
                string root = Path.Combine(Path.GetTempPath(), "xrt real tor " + Guid.NewGuid().ToString("N")[..8]);
                AppDomain.CurrentDomain.ProcessExit += (_, _) =>
                {
                    try { Directory.Delete(root, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                };
                _installed = await new TorInstaller(root, proxyAddress: null).InstallAsync(null, CancellationToken.None);
            }

            return _installed;
        }
        finally
        {
            Gate.Release();
        }
    }

    /// <summary>Returns a built-in obfs4 line of the installed bundle with its address replaced by 192.0.2.1:443.</summary>
    private static string BogusBridge(TorTransportSet set)
    {
        string[] parts = set.BuiltIn["obfs4"][0].Split(' ');
        parts[1] = "192.0.2.1:443";
        return string.Join(' ', parts);
    }

    [Fact]
    public async Task TheRealBundleInstallsItsTransports()
    {
        if (!Enabled)
        {
            return;
        }

        InstalledTor installed = await InstallOnceAsync();
        Assert.Contains(' ', installed.Path);
        string dir = Path.GetDirectoryName(installed.Path)!;
        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "install.json")));
        JsonElement transports = manifest.RootElement.GetProperty("transports");
        Assert.Equal(64, transports.GetProperty(TorTransports.LyrebirdFileName).GetString()!.Length);
        Assert.Equal(64, transports.GetProperty(TorTransports.ConfigName).GetString()!.Length);
        Assert.Equal(
            new[] { TorTransports.LyrebirdFileName, TorTransports.ConfigName }.Order(StringComparer.Ordinal),
            Directory.EnumerateFileSystemEntries(Path.Combine(dir, TorTransports.FolderName)).Select(Path.GetFileName).Order(StringComparer.Ordinal));

        TorInstaller.EnsureMatchesManifest(installed.Path);
        TorTransportSet set = TorInstaller.TransportsFor(installed.Path)!;
        Assert.All(new[] { "obfs4", "meek_lite", "webtunnel", "snowflake" }, t => Assert.Contains(t, set.Available));
        Assert.NotNull(TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, null, installed.Path));
        Assert.NotNull(TorBridgeConfig.Resolve(TorBridgeConfig.Snowflake, null, installed.Path));
    }

    [Fact]
    public async Task TorStartsLyrebirdFromItsOwnFolder()
    {
        if (!Enabled)
        {
            return;
        }

        InstalledTor installed = await InstallOnceAsync();
        TorTransportSet set = TorInstaller.TransportsFor(installed.Path)!;
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Custom, [BogusBridge(set)], installed.Path)!;
        string data = Directory.CreateTempSubdirectory("xrt-real-tor-data-").FullName;
        try
        {
            await using var proc = new TorProcess(installed.Path, data);
            using var cts = new CancellationTokenSource();
            Task start = proc.StartAsync(null, TimeSpan.FromMinutes(2), cts.Token, bridges: config);
            await Task.Delay(TimeSpan.FromSeconds(8));

            string kept = string.Join("\n", proc.KeptLinesForTesting);
            bool lyrebirdRuns = LyrebirdProcesses(set.Lyrebird).Count > 0;
            Assert.False(start.IsCompleted, "tor stopped: " + kept);
            Assert.True(lyrebirdRuns, "no lyrebird child: " + kept);
            Assert.DoesNotContain(proc.KeptLinesForTesting, l => l.Contains("Managed proxy", StringComparison.Ordinal)
                                                                 && (l.Contains("terminated", StringComparison.Ordinal) || l.Contains("failed", StringComparison.Ordinal)));
            Assert.DoesNotContain("192.0.2.1", kept, StringComparison.Ordinal);

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start);
            for (int i = 0; i < 50 && LyrebirdProcesses(set.Lyrebird).Count > 0; i++)
            {
                await Task.Delay(100);
            }

            Assert.Empty(LyrebirdProcesses(set.Lyrebird)); // it ends with tor
        }
        finally
        {
            try { Directory.Delete(data, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task TorAcceptsTheGeneratedTorrc()
    {
        if (!Enabled)
        {
            return;
        }

        InstalledTor installed = await InstallOnceAsync();
        TorTransportSet set = TorInstaller.TransportsFor(installed.Path)!;
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Custom,
            [BogusBridge(set), "snowflake 192.0.2.3:80", "[2001:db8::5]:443"], installed.Path)!;
        string data = Directory.CreateTempSubdirectory("xrt-real-tor-verify-").FullName;
        try
        {
            string torrc = TorProcess.WriteConfig(data, config, OperatingSystem.IsWindows());
            var psi = new ProcessStartInfo
            {
                FileName = installed.Path,
                WorkingDirectory = Path.GetDirectoryName(installed.Path)!,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            foreach (string arg in new[] { "--verify-config", "--defaults-torrc", TorProcess.WriteEmptyConfig(data), "-f", torrc, "--DataDirectory", data })
            {
                psi.ArgumentList.Add(arg);
            }

            TorProcess.AddLibraryPath(psi, installed.Path);
            using Process tor = Process.Start(psi)!;
            string output = await tor.StandardOutput.ReadToEndAsync();
            await tor.WaitForExitAsync();
            Assert.True(tor.ExitCode == 0, output);
            Assert.Contains("Configuration was valid", output, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(data, recursive: true); } catch (IOException) { }
        }
    }

    /// <summary>Returns the running lyrebird processes started from <paramref name="path"/>. Only the end of the path is
    /// compared (the test's own folder and below): on Windows the temporary folder can come in its 8.3 short form
    /// (C:\Users\RUNNER~1\...), while a process reports the long one.</summary>
    private static List<Process> LyrebirdProcesses(string path)
    {
        string[] parts = Path.GetFullPath(path).Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string tail = Path.DirectorySeparatorChar + string.Join(Path.DirectorySeparatorChar, parts[^Math.Min(4, parts.Length)..]);
        var found = new List<Process>();
        foreach (Process p in Process.GetProcessesByName("lyrebird"))
        {
            try
            {
                if (!p.HasExited && (p.MainModule?.FileName ?? string.Empty).EndsWith(tail,
                        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                {
                    found.Add(p);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException)
            {
                // gone, or another account's
            }
        }

        return found;
    }
}

/// <summary>
/// Connects through a built-in obfs4 bridge of the real bundle, end to end: the install, the bridges read from its
/// verified pt_config.json, and tor bootstrapped to 100%. It reaches real bridges, so it runs only with
/// XRYPT_REAL_TOR_BOOTSTRAP=1 as well, by hand; no CI job sets it.
/// </summary>
[Collection(PinPolicyCollection.Name)]
public sealed class RealTorBridgeBootstrapTests
{
    [Fact]
    public async Task ABuiltInObfsFourBridgeConnects()
    {
        if (!RealTorBridgeLaunchTests.Enabled || Environment.GetEnvironmentVariable("XRYPT_REAL_TOR_BOOTSTRAP") != "1")
        {
            return;
        }

        InstalledTor installed = await RealTorBridgeLaunchTests.InstallOnceAsync();
        TorBridgeConfig config = TorBridgeConfig.Resolve(TorBridgeConfig.Obfs4, null, installed.Path)!;
        string data = Directory.CreateTempSubdirectory("xrt-real-tor-boot-").FullName;
        try
        {
            var steps = new List<int>();
            await using var proc = new TorProcess(installed.Path, data);
            var sw = Stopwatch.StartNew();
            await proc.StartAsync(new Progress<TorBootstrap>(b => { lock (steps) { steps.Add(b.Percent); } }), TimeSpan.FromMinutes(5), default, bridges: config);
            Console.WriteLine($"REAL bootstrap through {config.Bridges.Count} built-in obfs4 bridges: 100% after {sw.Elapsed.TotalSeconds:0} s");
            Assert.False(proc.HasExited);
            Assert.DoesNotContain(proc.KeptLinesForTesting, l => l.Contains("37.218.245.14", StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(data, recursive: true); } catch (IOException) { }
        }
    }
}
