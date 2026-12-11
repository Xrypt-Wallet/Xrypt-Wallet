using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;

namespace Xrypt.Engine.Tor;

/// <summary>Reports how far Tor has progressed in connecting to the network.</summary>
/// <param name="Percent">0 to 100, where 100 means circuits can be built.</param>
/// <param name="Summary">Tor's own description of the step ("Loading relay descriptors").</param>
public sealed record TorBootstrap(int Percent, string Summary);

/// <summary>
/// Runs one tor child process as a SOCKS proxy on a loopback port and nothing more: a client only (never a
/// relay), with no control port, its own data directory, and the system torrc files ignored so that nothing
/// outside the app changes its behavior.
///
/// The process lives exactly as long as the app. On Windows the kill-on-close job object ties it to the app,
/// and on every platform Tor's own __OwningControllerProcess makes it exit when the app is gone.
/// <see cref="StartAsync"/> returns only after Tor reports "Bootstrapped 100%", so anything routed through
/// <see cref="SocksAddress"/> afterwards can reach the network.
/// </summary>
public sealed partial class TorProcess : IAsyncDisposable
{
    private readonly string _torBinary;
    private readonly string _dataDirectory;
    private readonly ConcurrentQueue<string> _tail = new();
    private Process? _process;

    /// <summary>Whether this start uses bridges, so that every line kept from tor's output has them scrubbed.</summary>
    private bool _scrub;
    private ManualResetEventSlim? _parentThreadRelease;
    private const int TailMax = 40;

    /// <param name="torBinary">The full path to tor.</param>
    /// <param name="dataDirectory">Tor's DataDirectory, private to this user and kept between runs so a restart
    /// does not download the whole consensus again.</param>
    /// <param name="socksPort">The loopback port for the SOCKS listener; 0 picks a free one.</param>
    /// <param name="isolatedPorts">Extra loopback SOCKS ports, one per wallet. Tor never puts streams from
    /// different ports on the same circuit. A 0 picks a free port.</param>
    public TorProcess(string torBinary, string dataDirectory, int socksPort = 0, IReadOnlyList<int>? isolatedPorts = null)
    {
        _torBinary = torBinary ?? throw new ArgumentNullException(nameof(torBinary));
        _dataDirectory = dataDirectory ?? throw new ArgumentNullException(nameof(dataDirectory));
        SocksPort = socksPort > 0 ? socksPort : FreeLocalPort();
        var ports = new List<int>();
        foreach (int wanted in isolatedPorts ?? [])
        {
            int port = wanted;
            while (port <= 0 || port == SocksPort || ports.Contains(port))
            {
                port = FreeLocalPort();
            }

            ports.Add(port);
        }

        IsolatedPorts = ports;
    }

    public int SocksPort { get; }

    /// <summary>Gets the extra SOCKS ports (see the constructor), each a route whose circuits no other port shares.</summary>
    public IReadOnlyList<int> IsolatedPorts { get; }

    /// <summary>Gets "127.0.0.1:&lt;port&gt;", the address wallet-rpc's --proxy and the app's own requests use.</summary>
    public string SocksAddress => "127.0.0.1:" + SocksPort.ToString(CultureInfo.InvariantCulture);

    /// <summary>Raised on a thread-pool thread when tor exits after it was started.</summary>
    public event Action? Exited;

    public bool HasExited
    {
        get
        {
            try
            {
                return _process is null || _process.HasExited;
            }
            catch (InvalidOperationException)
            {
                return true;
            }
        }
    }

    /// <summary>
    /// Writes the empty file that replaces the system-wide torrc and torrc-defaults, so a torrc installed by
    /// something else (a system tor, a relay configuration) cannot add listeners or change this tor. It is
    /// rewritten empty on every start, because content left in it by another program or a crash would be read
    /// as this tor's own configuration.
    /// </summary>
    internal static string WriteEmptyConfig(string dataDirectory)
    {
        string emptyConfig = Path.Combine(dataDirectory, "torrc.empty");
        RestrictedFiles.WriteAllText(emptyConfig, string.Empty);
        return emptyConfig;
    }

    /// <summary>
    /// Writes the torrc passed as <c>-f</c>: the bridges of this start (<see cref="TorBridgeConfig.Torrc"/>), or nothing
    /// without bridges. It is rewritten on every start in the private data folder, so bridges that were turned off are
    /// gone from it, and bridge lines never reach the command line, where another account could read them.
    /// </summary>
    internal static string WriteConfig(string dataDirectory, TorBridgeConfig? bridges, bool windows)
    {
        string config = Path.Combine(dataDirectory, "torrc");
        RestrictedFiles.WriteAllText(config, bridges?.Torrc(windows) ?? string.Empty);
        return config;
    }

    /// <summary>Starts tor and waits until it has bootstrapped, failed, or <paramref name="timeout"/> has passed.</summary>
    /// <exception cref="InvalidOperationException">tor exited or reported an error; the message quotes it.</exception>
    /// <exception cref="TimeoutException">tor did not bootstrap in time.</exception>
    /// <param name="beforeSpawn">Runs after the binary is checked and the data folder and configuration are written,
    /// right before tor is started, which is when a caller holding tor's ports gives them up (S1-08), so they are free
    /// for as short a time as possible. A start that fails earlier never runs it.</param>
    /// <param name="bridges">The bridges of this start (<see cref="TorBridgeConfig.Resolve"/>), or null for none. With
    /// a transport, tor runs in its own folder, so that the relative path of lyrebird in the torrc holds; every line kept
    /// from its output has bridge addresses, fingerprints and options replaced by "[bridge]".</param>
    public async Task StartAsync(IProgress<TorBootstrap>? progress, TimeSpan timeout, CancellationToken ct, Action? beforeSpawn = null,
        TorBridgeConfig? bridges = null)
    {
        if (_process is not null)
        {
            throw new InvalidOperationException("Tor is already running.");
        }

        ExecutableLocator.EnsureLaunchable(_torBinary);
        TorInstaller.EnsureMatchesManifest(_torBinary);
        RestrictedFiles.EnsureDirectory(_dataDirectory);

        string emptyConfig = WriteEmptyConfig(_dataDirectory);
        string config = WriteConfig(_dataDirectory, bridges, OperatingSystem.IsWindows());
        _scrub = bridges is not null;

        var psi = new ProcessStartInfo
        {
            FileName = _torBinary,
            WorkingDirectory = bridges?.UsesTransports == true ? Path.GetDirectoryName(_torBinary)! : _dataDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        void Option(string name, string value)
        {
            psi.ArgumentList.Add(name);
            psi.ArgumentList.Add(value);
        }

        Option("--defaults-torrc", emptyConfig);
        Option("-f", config);
        Option("--SocksPort", DefaultSocksPortArg(SocksAddress));
        foreach (int port in IsolatedPorts)
        {
            Option("--SocksPort", "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)); // tor keeps every repeated SocksPort
        }

        Option("--ControlPort", "0");
        Option("--ORPort", "0");
        Option("--DataDirectory", _dataDirectory);
        Option("--ClientOnly", "1");
        Option("--AvoidDiskWrites", "1");
        Option("--SafeLogging", "1");
        Option("--Log", "notice stdout");
        Option("--__OwningControllerProcess", Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        string dir = Path.GetDirectoryName(_torBinary) ?? string.Empty;
        foreach ((string option, string file) in new[] { ("--GeoIPFile", "geoip"), ("--GeoIPv6File", "geoip6") })
        {
            string path = Path.Combine(dir, file);
            if (File.Exists(path))
            {
                Option(option, path);
            }
        }

        AddLibraryPath(psi, _torBinary);

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int refused = 0;
        void OnLine(string line)
        {
            Remember(line);
            if (ParseBootstrap(line) is { } step)
            {
                progress?.Report(step);
                if (step.Percent >= 100)
                {
                    ready.TrySetResult();
                }
            }
            else if (IsErrorLine(line))
            {
                ready.TrySetException(new InvalidOperationException("Tor stopped with an error: " + Clean(_scrub ? ScrubBridges(line) : line)));
            }
            else if (IsConnectRefusedLocally(line) && Interlocked.Increment(ref refused) >= RefusalsBeforeGivingUp)
            {
                // The OS refused every outgoing connection (WSAEACCES or EACCES), which means a firewall or security
                // product blocks this tor binary. Waiting cannot help, so the message says what to fix.
                ready.TrySetException(new InvalidOperationException(
                    $"Your firewall or security software is blocking tor from connecting. Allow \"{_torBinary}\" to make " +
                    "outgoing connections, then start Tor again."));
            }
        }

        beforeSpawn?.Invoke();
        Process process;
        try
        {
            (process, ManualResetEventSlim? release) =
                await SessionSweeper.StartWithParentDeathSignalAsync(psi, "tor-parent", "tor").ConfigureAwait(false);
            _parentThreadRelease = release;
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            throw new InvalidOperationException($"'{_torBinary}' could not be run: {ex.Message}", ex);
        }

        _process = process;
        WindowsChildJob.TryAssign(process);
        ProcessHardening.Track(process);
        process.OutputDataReceived += (sender, e) =>
        {
            if (e.Data is not null)
            {
                OnLine(e.Data);
            }
        };
        process.ErrorDataReceived += (sender, e) =>
        {
            if (e.Data is not null)
            {
                Remember(e.Data);
            }
        };
        process.Exited += (sender, e) =>
        {
            ready.TrySetException(new InvalidOperationException("Tor exited before it connected. " + LastLines()));
            Exited?.Invoke();
        };
        process.EnableRaisingEvents = true;
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (process.HasExited)
        {
            ready.TrySetException(new InvalidOperationException("Tor exited before it connected. " + LastLines()));
        }

        try
        {
            await ready.Task.WaitAsync(timeout, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            await StopAsync().ConfigureAwait(false);
            throw new TimeoutException("Tor did not finish connecting in time. " + LastLines());
        }
        catch
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async Task StopAsync()
    {
        Process? p = Interlocked.Exchange(ref _process, null); // only one of several concurrent stops does the work
        if (p is null)
        {
            return;
        }

        try
        {
            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
                using var killTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await p.WaitForExitAsync(killTimeout.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            Log.WarnOnce("tor-stop", "Stopping tor failed: " + ex.GetType().Name);
        }
        finally
        {
            p.Dispose();
            Interlocked.Exchange(ref _parentThreadRelease, null)?.Set();
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    /// <summary>Returns the main SocksPort argument, which isolates streams by destination address.</summary>
    internal static string DefaultSocksPortArg(string socksAddress) => socksAddress + " IsolateDestAddr";

    /// <summary>
    /// Points the loader at tor's own folder, where the Expert Bundle keeps its libraries (libevent and OpenSSL
    /// on Linux, libevent on macOS) as Tor Browser's launcher expects. This happens only for a tor the installer
    /// placed, whose libraries are on the manifest, and never for any other tor.
    /// </summary>
    internal static void AddLibraryPath(ProcessStartInfo psi, string binaryPath, bool stagedVerifiedBundle = false)
    {
        string? dir = Path.GetDirectoryName(binaryPath);
        if (dir is null || OperatingSystem.IsWindows() || !(stagedVerifiedBundle || TorInstaller.IsInstallerManaged(binaryPath)))
        {
            return; // the loader path is set only for the folder the installer verified
        }

        string variable = OperatingSystem.IsMacOS() ? "DYLD_LIBRARY_PATH" : "LD_LIBRARY_PATH";
        string pattern = OperatingSystem.IsMacOS() ? "*.dylib" : "*.so*";
        try
        {
            if (Directory.EnumerateFiles(dir, pattern).Any())
            {
                psi.Environment[variable] = dir;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // the folder cannot be listed, so tor runs without a loader path
        }
    }

    /// <summary>The number of local refusals after which tor counts as blocked; it tries several relays at once.</summary>
    internal const int RefusalsBeforeGivingUp = 6;

    /// <summary>Returns whether a bootstrap warning was caused by the local OS refusing the connection.</summary>
    internal static bool IsConnectRefusedLocally(string line) =>
        line.Contains("Problem bootstrapping", StringComparison.Ordinal)
        && (line.Contains("WSAEACCES", StringComparison.Ordinal) || line.Contains("Permission denied", StringComparison.Ordinal));

    /// <summary>Parses "... [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors" into (45, "Loading relay descriptors").</summary>
    internal static TorBootstrap? ParseBootstrap(string line)
    {
        Match m = BootstrapLine().Match(line);
        if (!m.Success || !int.TryParse(m.Groups["pct"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int pct) || pct > 100)
        {
            return null;
        }

        return new TorBootstrap(pct, m.Groups["summary"].Value.Trim());
    }

    private void Remember(string line)
    {
        _tail.Enqueue(_scrub ? ScrubBridges(line) : line);
        while (_tail.Count > TailMax)
        {
            _tail.TryDequeue(out string? dropped);
        }
    }

    private string LastLines()
    {
        string[] lines = _tail.Where(l => l.Contains("[warn]", StringComparison.Ordinal) || l.Contains("[err]", StringComparison.Ordinal)).ToArray();
        if (lines.Length == 0)
        {
            lines = _tail.ToArray();
        }

        return lines.Length == 0 ? "(tor printed nothing)" : "Last output: " + string.Join(" | ", lines[^Math.Min(3, lines.Length)..].Select(Clean));
    }

    /// <summary>Gets the lines kept from tor's output, scrubbed when bridges are on (tests only).</summary>
    internal IReadOnlyList<string> KeptLinesForTesting => [.. _tail];

    /// <summary>
    /// Replaces what would identify a bridge in a line of tor's or lyrebird's output with "[bridge]": IPv4 and IPv6
    /// addresses with or without a port, 40-digit fingerprints (with a nickname after ~), bridge nicknames in
    /// "descriptor '...'", URLs, and the values of cert, url, front, fronts, ice and fingerprint. tor's SafeLogging does
    /// not cover every line (it names a new bridge descriptor with its address), so the program scrubs what it keeps
    /// itself. The time stamp at the start of a line is left as it is.
    /// </summary>
    internal static string ScrubBridges(string line)
    {
        const string Bridge = "[bridge]";
        line = BridgeOption().Replace(line, Bridge);
        line = Url().Replace(line, Bridge);
        line = DescriptorName().Replace(line, "${lead}" + Bridge + "'");
        line = Fingerprint().Replace(line, Bridge);
        line = BracketedIPv6().Replace(line, Bridge);
        line = BareIPv6().Replace(line, Bridge);
        line = IPv4().Replace(line, Bridge);
        return line;
    }

    [GeneratedRegex(@"\b(?:cert|url|front|fronts|ice|fingerprint)=\S+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex BridgeOption();

    [GeneratedRegex(@"\b[A-Za-z][A-Za-z0-9+.-]*://\S+", RegexOptions.CultureInvariant)]
    private static partial Regex Url();

    [GeneratedRegex(@"(?<lead>descriptor ')[^']*'", RegexOptions.CultureInvariant)]
    private static partial Regex DescriptorName();

    [GeneratedRegex(@"\$?\b[0-9A-Fa-f]{40}\b(?:~[A-Za-z0-9]{1,19})?", RegexOptions.CultureInvariant)]
    private static partial Regex Fingerprint();

    [GeneratedRegex(@"\[[0-9A-Fa-f:.]{2,45}\](?::\d{1,5})?", RegexOptions.CultureInvariant)]
    private static partial Regex BracketedIPv6();

    [GeneratedRegex(@"(?<![\w:.])(?:(?=[0-9A-Fa-f:.]*::)[0-9A-Fa-f:.]{3,45}|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4})(?![\w:.])", RegexOptions.CultureInvariant)]
    private static partial Regex BareIPv6();

    [GeneratedRegex(@"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?![\w.])", RegexOptions.CultureInvariant)]
    private static partial Regex IPv4();

    /// <summary>Returns a tor log line without its timestamp ("[err] Could not bind ...").</summary>
    private static string Clean(string line)
    {
        int bracket = line.IndexOf('[', StringComparison.Ordinal);
        return (bracket >= 0 ? line[bracket..] : line).Trim();
    }

    private static int FreeLocalPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }

    // Both are anchored on tor's own log prefix (time stamp and level), because some warn lines quote text from a
    // relay or a directory server, such as an HTTP reason phrase, which could otherwise read as progress or an error.
    [GeneratedRegex(@"^\w{3} \d{2} \d{2}:\d{2}:\d{2}\.\d+ \[notice\] Bootstrapped (?<pct>\d{1,3})%(?: \([^)]*\))?:?(?<summary>.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex BootstrapLine();

    [GeneratedRegex(@"^\w{3} \d{2} \d{2}:\d{2}:\d{2}\.\d+ \[err\] ", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorLine();

    /// <summary>Returns whether <paramref name="line"/> is one of tor's own error lines, which end a start.</summary>
    internal static bool IsErrorLine(string line) => ErrorLine().IsMatch(line);
}
