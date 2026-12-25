using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tor;

namespace Xrypt.App;

/// <summary>The location of the built-in Tor.</summary>
public enum TorState
{
    Off,
    Starting,
    Ready,
    Failed,
}

/// <summary>Thrown when the built-in Tor is not connected, so traffic that must use it cannot be
/// sent.</summary>
public class TorNotReadyException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Thrown when the chosen route cannot carry the address of a node (<see
/// cref="Xrypt.Engine.Rpc.NodeProbe.RouteProblem"/>). Nothing was sent, and only that node is concerned.</summary>
public sealed class NodeNeedsRouteException(string message) : TorNotReadyException(message);

/// <summary>The bridges chosen in the settings: <see cref="TorBridgeConfig.Modes"/>, the pasted lines, and whether
/// settings that could not be read leave the choice unknown, in which case Tor does not start until the user chooses
/// bridges or none.</summary>
public sealed record TorBridgeChoice(string Mode, IReadOnlyList<string> Lines, bool Unknown)
{
    public static TorBridgeChoice NoBridges { get; } = new(TorBridgeConfig.None, [], false);
}

/// <summary>The Tor instance of the app. It starts with the app when the user enabled it, keeps
/// running while the app runs, and is the only route node traffic may take while it is on. It owns
/// one <see cref="TorProcess"/> at a time on a SOCKS port chosen once per run, so a restart never
/// strands a wallet backend started with the earlier port.
///
/// Every property changes on the UI thread (Settings and the route badge of the wallet bind to
/// them).</summary>
public sealed partial class TorController : ObservableObject
{
    private readonly Func<string> _installRoot;
    private readonly Func<string> _dataDirectory;
    private readonly Func<string> _configuredBinary;
    private TorProcess? _process;
    private Task<string>? _starting;
    private Task? _stoppingTask;
    private int _port;
    private bool _stopping;

    /// <summary>The number of wallets that can hold circuits of their own at once (see <see
    /// cref="WalletSocksAddress"/>).</summary>
    internal const int WalletPortCount = 8;

    /// <summary>The SOCKS ports reserved for wallets, chosen together with <see cref="_port"/> and kept for the
    /// run.</summary>
    private int[] _walletPorts = [];

    private int _nextWalletPort = -1;

    private readonly Func<bool> _shouldRun;

    private readonly Func<TorBridgeChoice> _bridges;

    private readonly Func<bool> _staysOffline;

    /// <param name="bridges">The bridges chosen in the settings, read at every start; none when omitted.</param>
    /// <param name="staysOffline">Whether no connection is allowed, read at every start; no when omitted.</param>
    internal TorController(Func<string> installRoot, Func<string> dataDirectory, Func<string> configuredBinary, Func<bool> shouldRun,
        Func<TorBridgeChoice>? bridges = null, Func<bool>? staysOffline = null)
    {
        _staysOffline = staysOffline ?? (() => false);
        _installRoot = installRoot;
        _dataDirectory = dataDirectory;
        _configuredBinary = configuredBinary;
        _shouldRun = shouldRun;
        _bridges = bridges ?? (() => TorBridgeChoice.NoBridges);
    }

    /// <summary>Gets or sets the bootstrap allowance without bridges, 3 minutes (a check shortens it).</summary>
    internal TimeSpan Allowance { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>Gets or sets the bootstrap allowance with bridges, 5 minutes, since Snowflake and meek take longer (a check
    /// shortens it).</summary>
    internal TimeSpan BridgeAllowance { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Gets or sets how long a start through bridges may stay under <see cref="SlowBridgePercent"/> before <see
    /// cref="BridgesSlow"/> says a bridge may be blocked: a minute (a check shortens it).</summary>
    internal TimeSpan SlowBridgesAfter { get; set; } = TimeSpan.FromSeconds(60);

    internal const int SlowBridgePercent = 15;

    internal const string BridgeTimeout = "Tor did not connect through the bridges. Try another type, or other bridges.";

    internal const string BridgesUnknownText =
        "The settings file could not be read, so Xrypt does not know whether you use bridges. Tor does not start until you choose bridges, or no bridges, in Settings, Network & privacy.";

    /// <summary>Gets whether the running Tor, or the start under way, goes through bridges.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    private bool _throughBridges;

    /// <summary>Gets whether a start through bridges has stayed under 15% for a minute, so a bridge may be blocked.</summary>
    [ObservableProperty] private bool _bridgesSlow;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsReady))]
    [NotifyPropertyChangedFor(nameof(IsStarting))]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    private TorState _state;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    private int _percent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusText))]
    private string _detail = string.Empty;

    /// <summary>Gets "127.0.0.1:port" while connected.</summary>
    [ObservableProperty] private string _socksAddress = string.Empty;

    public bool IsReady => State == TorState.Ready;

    public bool IsStarting => State == TorState.Starting;

    public string StatusText => State switch
    {
        TorState.Starting => $"Tor is connecting… {Percent}%" + (Detail.Length > 0 ? $" · {Detail}" : string.Empty),
        TorState.Ready => (ThroughBridges ? "Tor connected through bridges" : "Tor connected") + $" · SOCKS {SocksAddress}",
        TorState.Failed => Detail,
        _ => "Tor is off.",
    };

    /// <summary>Returns the tor binary to run: the one set in Settings, otherwise the one Xrypt
    /// installed, otherwise tor on PATH; an empty string when there is none.</summary>
    public string ResolveBinary()
    {
        string configured = _configuredBinary().Trim();
        if (configured.Length > 0)
        {
            return ExecutableLocator.ResolveConfigured(configured, Environment.GetEnvironmentVariable("PATH"));
        }

        return TorInstaller.FindInstalledVerified(_installRoot())
               ?? ExecutableLocator.FindOnPath(TorInstaller.TorFileName, Environment.GetEnvironmentVariable("PATH"))
               ?? string.Empty; // an install that no longer matches its hashes is not run and must be reinstalled from Settings
    }

    /// <summary>Starts Tor if it is not running and waits until it is connected.</summary>
    /// <returns>Its SOCKS address.</returns> <exception cref="TorNotReadyException">Thrown when it
    /// could not connect; the message explains why.</exception>
    public Task<string> EnsureStartedAsync(CancellationToken ct = default)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            return Dispatcher.UIThread.InvokeAsync(() => EnsureStartedAsync(ct));
        }

        if (_staysOffline())
        {
            return Task.FromException<string>(new TorNotReadyException(AppServices.StaysOfflineText));
        }

        if (_stoppingTask is null && State == TorState.Ready && _process is { HasExited: false })
        {
            return Task.FromResult(SocksAddress);
        }

        return EnsureStartedCoreAsync().WaitAsync(ct);
    }

    private async Task<string> EnsureStartedCoreAsync()
    {
        if (_stoppingTask is { } stop)
        {
            await stop;
        }

        if (State == TorState.Ready && _process is { HasExited: false })
        {
            return SocksAddress;
        }

        if (_starting is null)
        {
            _stopping = false;
            _starting = StartCoreAsync();
        }

        return await _starting;
    }

    private async Task<string> StartCoreAsync()
    {
        // Must never complete synchronously. The caller stores this task in _starting, which the
        // finally block below clears, and a synchronous failure would clear it before it was
        // stored.
        await Task.Yield();
        using var startCts = new CancellationTokenSource();
        _startCts = startCts;
        TorProcess? process = null;
        try
        {
            if (_stopping)
            {
                throw new TorNotReadyException(StoppedWhileStarting);
            }

            if (_staysOffline())
            {
                throw new TorNotReadyException(AppServices.StaysOfflineText); // saved while this start waited for a stop
            }

            string binary = ResolveBinary();
            if (binary.Length == 0)
            {
                throw new TorNotReadyException("Tor is not installed. Use Download & install in the Network & privacy section of Settings, or pick a tor of your own.");
            }

            // The bridges are resolved at every start, automatic restarts included, and a choice that cannot be served
            // refuses the start: tor never runs without the bridges the user chose.
            TorBridgeChoice choice = _bridges();
            if (choice.Unknown)
            {
                throw new TorNotReadyException(BridgesUnknownText);
            }

            TorBridgeConfig? bridges;
            try
            {
                bridges = TorBridgeConfig.Resolve(choice.Mode, choice.Lines, binary);
            }
            catch (InvalidOperationException ex)
            {
                throw new TorNotReadyException(ex.Message, ex);
            }

            ThroughBridges = bridges is not null;
            BridgesSlow = false;
            State = TorState.Starting;
            Percent = 0;
            Detail = string.Empty;

            TorProcess started = NewProcess(binary, _dataDirectory(), _port, _walletPorts.Length > 0 ? _walletPorts : new int[WalletPortCount]);
            process = started;
            _port = started.SocksPort; // the same ports for the rest of this run
            _walletPorts = [.. started.IsolatedPorts];
            started.Exited += () =>
            {
                if (ReferenceEquals(_process, started) || ReferenceEquals(_stoppingProcess, started))
                {
                    GuardPorts(); // immediately, before anything else can bind them (including during a stop)
                }

                Dispatcher.UIThread.Post(() => OnExited(started));
            };
            _process = started;

            var progress = new Progress<TorBootstrap>(b =>
            {
                Percent = b.Percent;
                Detail = b.Summary;
            });
            if (bridges is not null)
            {
                _ = FlagSlowBridgesAsync(started);
            }

            try
            {
                // StopAsync cancels this, so a stop during the bootstrap (up to 3 minutes, 5 with bridges) returns at
                // once.
                // The guards go only once tor is checked and its files are written, right before it binds the ports.
                await started.StartAsync(progress, bridges is null ? Allowance : BridgeAllowance, startCts.Token,
                    beforeSpawn: ReleasePortGuards, bridges: bridges);
            }
            catch (OperationCanceledException) when (_stopping)
            {
                throw new TorNotReadyException(StoppedWhileStarting);
            }
            catch (TimeoutException ex) when (bridges is not null)
            {
                throw new TorNotReadyException(BridgeTimeout, ex);
            }
            catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or IOException)
            {
                throw new TorNotReadyException(ex.Message, ex);
            }

            if (_stopping)
            {
                await started.StopAsync();
                GuardPorts();
                throw new TorNotReadyException(StoppedWhileStarting);
            }

            SocksAddress = process.SocksAddress;
            Detail = string.Empty;
            State = TorState.Ready;
            _readySince = Environment.TickCount64; // after a minute of being held, a later crash gets its restarts back (see OnExited)
            Log.Info("Built-in Tor connected.");
            return SocksAddress;
        }
        catch (Exception unexpected) when (unexpected is not TorNotReadyException)
        {
            // Any other failure (a port that could not be taken, a file it may not run or read) is treated as a
            // failed connection, so a start never stays at connecting after giving up its ports.
            var ex = new TorNotReadyException("Tor did not start: " + unexpected.Message, unexpected);
            Log.Warn("Built-in Tor could not start: " + unexpected.GetType().Name);
            await FailStartAsync(process, ex);
            throw ex;
        }
        catch (TorNotReadyException ex)
        {
            await FailStartAsync(process, ex);
            throw;
        }
        finally
        {
            _startCts = null;
            _starting = null;
        }
    }

    /// <summary>Cleans up a failed start: its own process is stopped, the state explains why (unless it was stopped
    /// on purpose), and the app holds the ports again, so nothing else can take them while no tor does.</summary>
    private async Task FailStartAsync(TorProcess? process, TorNotReadyException ex)
    {
        // Only the process of this start, since a later start may already have replaced it.
        if (process is not null && ReferenceEquals(_process, process))
        {
            _process = null;
        }

        if (!_stopping)
        {
            State = TorState.Failed;
            Detail = ex.Message;
            Log.Warn("Built-in Tor did not connect: " + ex.GetType().Name);
        }

        if (process is not null)
        {
            try { await process.StopAsync(); } catch { /* best effort: it may never have started */ }
        }

        GuardPorts(); // released for tor just before it failed (nothing happens when they are already held)
    }

    /// <summary>Sets <see cref="BridgesSlow"/> when the start through bridges of <paramref name="process"/> is still under
    /// <see cref="SlowBridgePercent"/> after <see cref="SlowBridgesAfter"/>. Any change of state clears it.</summary>
    private async Task FlagSlowBridgesAsync(TorProcess process)
    {
        await Task.Delay(SlowBridgesAfter);
        if (ReferenceEquals(_process, process) && State == TorState.Starting && Percent < SlowBridgePercent)
        {
            BridgesSlow = true;
        }
    }

    partial void OnStateChanged(TorState value)
    {
        if (value != TorState.Starting)
        {
            BridgesSlow = false;
        }
    }

    /// <summary>Creates the tor process a start runs (a check can create one that fails the way the real one
    /// can).</summary>
    internal Func<string, string, int, int[], TorProcess> NewProcess { get; set; } =
        (binary, dataDirectory, port, walletPorts) => new TorProcess(binary, dataDirectory, port, walletPorts);

    /// <summary>Returns the SOCKS address for a wallet being opened once Tor is connected: the next reserved
    /// wallet port in turn, or <paramref name="shared"/> (the address <see cref="EnsureStartedAsync"/>
    /// returned) when there are none. Tor never puts streams from different ports on one circuit, so up to
    /// <see cref="WalletPortCount"/> wallets open at the same time reach their nodes over circuits the
    /// others do not use, and a wallet opened again (after a lock, or under the other password) takes the
    /// next port and new circuits.</summary>
    public string WalletSocksAddress(string shared)
    {
        int[] ports = _walletPorts;
        if (ports.Length == 0)
        {
            return shared;
        }

        uint turn = (uint)Interlocked.Increment(ref _nextWalletPort);
        return "127.0.0.1:" + ports[turn % (uint)ports.Length].ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private const string StoppedWhileStarting = "Tor was turned off before its connection was ready.";

    /// <summary>Cancels the bootstrap wait of the start in progress (set while <see cref="StartCoreAsync"/>
    /// runs).</summary>
    private CancellationTokenSource? _startCts;

    /// <summary>The process a stop is ending (<see cref="StopCoreAsync"/> removes it from <see cref="_process"/>
    /// first).</summary>
    private TorProcess? _stoppingProcess;

    private void OnExited(TorProcess process)
    {
        if (!ReferenceEquals(process, _process) || _stopping)
        {
            return;
        }

        _process = null;
        SocksAddress = string.Empty;
        State = TorState.Failed;
        Log.Warn("Built-in Tor exited on its own.");
        _autoRestarts = RestartsSoFar(_autoRestarts, _readySince, Environment.TickCount64);
        _readySince = null;
        if (_autoRestarts < MaxAutoRestarts)
        {
            _autoRestarts++;
            Detail = "Tor stopped on its own and is starting again; node traffic waits until then.";
            _ = RestartAfterExitAsync();
        }
        else
        {
            Detail = "Tor stopped on its own. Node traffic waits until it runs again: restart Tor in Settings.";
        }
    }

    /// <summary>Automatic restarts after an unexpected exit, per run, because a tor that keeps failing needs a
    /// person.</summary>
    private const int MaxAutoRestarts = 3;

    private int _autoRestarts;

    /// <summary>When the running tor connected (Environment.TickCount64), or null while none is
    /// connected.</summary>
    private long? _readySince;

    /// <summary>How long a tor must stay connected before its crash counts as a new one, which resets its
    /// restarts.</summary>
    internal static readonly TimeSpan StableAfter = TimeSpan.FromSeconds(60);

    /// <summary>Returns the restarts already used when tor exits. It resets to zero once tor stayed connected for <see
    /// cref="StableAfter"/>, so a tor that connects and fails immediately keeps counting and stops at the
    /// limit.</summary>
    internal static int RestartsSoFar(int restarts, long? readySince, long now) =>
        readySince is { } since && now - since >= (long)StableAfter.TotalMilliseconds ? 0 : restarts;

    /// <summary>Wallets started through Tor keep its port, so their traffic simply resumes once it
    /// is back on that port.</summary>
    private async Task RestartAfterExitAsync()
    {
        await Task.Delay(TimeSpan.FromSeconds(3));
        if (State != TorState.Failed || _stopping || !_shouldRun())
        {
            return;
        }

        try
        {
            await EnsureStartedAsync();
        }
        catch (TorNotReadyException)
        {
            // StatusText explains why; Settings offer Start / restart.
        }
    }

    /// <summary>Sets a state to display without a tor behind it (UI snapshots and tests
    /// only).</summary>
    internal void ShowForPreview(TorState state, int percent = 0, string detail = "", string socks = "", int[]? walletPorts = null,
        bool bridges = false, bool bridgesSlow = false)
    {
        ThroughBridges = bridges;
        SocksAddress = socks; // before the state, as a start sets it, so the status line reads it
        State = state;
        Percent = percent;
        Detail = detail;
        _walletPorts = walletPorts ?? _walletPorts;
        BridgesSlow = bridgesSlow;
    }

    /// <summary>Gets whether a stop is still running (UI snapshots and tests only).</summary>
    internal bool StopInFlight => _stoppingTask is not null;

    /// <summary>Stops Tor (switched off, or the app is exiting).</summary>
    public Task StopAsync()
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            return Dispatcher.UIThread.InvokeAsync(StopAsync);
        }

        _stopping = true;
        if (_stoppingTask is { } inFlight)
        {
            return inFlight;
        }

        // A stop with nothing to wait for completes synchronously, and its finally block has
        // already cleared _stoppingTask when it returns; storing that completed task would make
        // every later StopAsync return it without stopping anything. Only a stop still in progress
        // is kept.
        Task stop = StopCoreAsync();
        if (!stop.IsCompleted)
        {
            _stoppingTask = stop;
        }

        return stop;
    }

    private async Task StopCoreAsync()
    {
        try
        {
            _startCts?.Cancel();
            TorProcess? p = _process;
            _stoppingProcess = p; // its exit still returns the ports at once, even though it is no longer _process
            _process = null;
            if (p is not null)
            {
                try
                {
                    await p.StopAsync();
                }
                finally
                {
                    GuardPorts(); // as soon as it is gone, not after the start in progress below has ended as well
                    _stoppingProcess = null;
                }
            }

            if (_starting is { } starting)
            {
                try
                {
                    await starting;
                }
                catch (Exception ex) when (ex is TorNotReadyException or OperationCanceledException)
                {
                    // an intentional stop cancels or aborts the start in progress
                }
            }

            GuardPorts(); // wallets started through Tor keep these ports, so their traffic stops here

            SocksAddress = string.Empty;
            Detail = string.Empty;
            State = TorState.Off;
        }
        finally
        {
            _stoppingTask = null;
        }
    }

    /// <summary>Stops Tor and starts it again on the same port.</summary>
    public async Task<string> RestartAsync()
    {
        await StopAsync();
        return await EnsureStartedAsync();
    }

    // ------------------------------------------------------------------ holding the ports between
    // runs

    // A wallet backend started through Tor keeps its SOCKS port for its whole life (--proxy). While no
    // tor holds that port (Tor stopped, switched off, restarting or crashed), another account on this
    // computer could listen there and receive the node traffic of the wallet, with no Tor and a node
    // of its own choice. Between runs the app therefore listens on the Tor ports itself and closes
    // every connection at once, so node traffic stops with Tor and nothing else can take the ports
    // until tor has them back.
    private readonly List<System.Net.Sockets.TcpListener> _portGuards = [];
    private readonly object _guardGate = new();

    /// <summary>Raised on the UI thread when another account on this computer holds one of the built-in Tor
    /// ports while no tor does (it took a port between the tor exit and the app hold, or during a restart
    /// handover). A wallet backend started through Tor would send its node traffic there, so the open profile
    /// locks, which stops those backends.</summary>
    public event Action? PortTaken;

    /// <summary>Returns whether another account holds a port (<see cref="LoopbackListeners"/>; the UI checks, which
    /// have no other account, simulate one).</summary>
    internal Func<int, bool> PortHeldByAnotherAccount { get; set; } = LoopbackListeners.HeldByAnotherAccount;

    /// <summary>Holds the Tor ports while no tor does, as far as possible. A port another program
    /// already took is logged, and one held by another account, or by a listener whose account cannot be read, raises
    /// <see cref="PortTaken"/>.</summary>
    private void GuardPorts()
    {
        var taken = new List<int>();
        lock (_guardGate)
        {
            if (_port == 0)
            {
                return;
            }

            // Ports guarded already are kept, and any that could not be guarded last time are tried again (S1-09).
            var guarded = _portGuards.Select(g => ((System.Net.IPEndPoint)g.LocalEndpoint).Port).ToHashSet();
            foreach (int port in _walletPorts.Prepend(_port).Where(p => !guarded.Contains(p)))
            {
                var guard = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port);
                try
                {
                    if (OperatingSystem.IsWindows())
                    {
                        guard.ExclusiveAddressUse = true;
                    }

                    guard.Start(1);
                    _portGuards.Add(guard);
                    _ = RefuseAllAsync(guard);
                }
                catch (System.Net.Sockets.SocketException)
                {
                    guard.Stop();
                    taken.Add(port);
                }
            }
        }

        if (taken.Count == 0)
        {
            return;
        }

        if (taken.Exists(port => PortHeldByAnotherAccount(port)))
        {
            Log.Warn("Another account on this computer holds a port of the built-in Tor while Tor is stopped.");
            Dispatcher.UIThread.Post(() => PortTaken?.Invoke());
        }
        else
        {
            Log.Warn("A port of the built-in Tor was in use by another program while Tor was stopped.");
        }
    }

    private static async Task RefuseAllAsync(System.Net.Sockets.TcpListener guard)
    {
        try
        {
            while (true)
            {
                using System.Net.Sockets.Socket refused = await guard.AcceptSocketAsync().ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // the guard was released for tor
        }
    }

    /// <summary>Releases the ports just before tor binds them.</summary>
    internal void ReleasePortGuards()
    {
        lock (_guardGate)
        {
            foreach (System.Net.Sockets.TcpListener guard in _portGuards)
            {
                guard.Stop();
            }

            _portGuards.Clear();
        }
    }

    /// <summary>Gets whether the app holds the Tor ports between runs (UI checks only).</summary>
    internal bool PortsGuarded
    {
        get
        {
            lock (_guardGate)
            {
                return _portGuards.Count > 0;
            }
        }
    }

    /// <summary>Returns the ports a run would choose, without a tor (UI checks only).</summary>
    internal void UsePortsForPreview(int socksPort, int[] walletPorts)
    {
        _port = socksPort;
        _walletPorts = walletPorts;
    }
}
