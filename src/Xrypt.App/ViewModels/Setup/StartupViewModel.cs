using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The first screen at launch. While the mark is shown it checks in the background that
/// the monero-wallet-rpc binary is present and the configured node is reachable, then moves to
/// vault creation (no vault yet) or the unlock screen.
///
/// It does not start monerod, which is a long-lived process managed outside the wallet; this screen
/// waits for it and reports status.</summary>
public sealed partial class StartupViewModel : ViewModelBase
{
    [ObservableProperty] private string _status = "Xrypt is starting…";
    [ObservableProperty] private string _detail = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowContinue))]
    private bool _canContinue;      // set when checks fail, so the user can go on anyway
    [ObservableProperty] private bool _checking = true;

    private readonly CancellationTokenSource _cts = new();

    /// <summary>Gets whether no working monero-wallet-rpc was found. The screen then asks the user
    /// to pick a copy or install one, instead of moving on to a wallet that cannot open.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowContinue))]
    private bool _needsBackend;

    /// <summary>Gets whether the plain Go on anyway button shows (the setup card has its own
    /// exit).</summary>
    public bool ShowContinue => CanContinue && !NeedsBackend;

    /// <summary>Gets the feedback for picking a copy (for example, that the chosen file is not
    /// monero-wallet-rpc).</summary>
    [ObservableProperty] private string _chooseResult = string.Empty;

    /// <summary>Gets the footer, which names this release as Settings, About does.</summary>
    public static string VersionNote { get; } = "v" + (System.Reflection.CustomAttributeExtensions
        .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(StartupViewModel).Assembly)
        ?.InformationalVersion ?? "").Split('+')[0];

    /// <summary>Gets the "Download &amp; install" step for monero-wallet-rpc.</summary>
    public WalletRpcSetupViewModel Setup { get; } = new();

    /// <summary>Gets the first-run route choice on the setup card, before the download, which uses that route. It is
    /// not offered when this computer has a vault or the copy of a missing one; Settings, behind the password, change the
    /// route then.</summary>
    public RouteChoiceViewModel Route { get; } = new(offered: !VaultStore.IsLockedHere(AppServices.Instance.VaultPath), heading: false);

    /// <summary>Gets or sets the file picker supplied by the view, which returns the chosen path or
    /// null.</summary>
    public Func<Task<string?>>? BrowseHandler { get; set; }

    // Completed once a working wallet-rpc is configured (installed or chosen) while NeedsBackend
    // holds.
    private readonly TaskCompletionSource _backendReady = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Occurs once startup is done and the app can go on to the next screen.</summary>
    public event Action? Ready;

    /// <summary>Gets whether picking a copy happens in Settings because this computer has a vault;
    /// Settings ask for one of its passwords first, since the chosen program receives the
    /// seeds.</summary>
    public event Action? SettingsRequested;

    public StartupViewModel()
    {
        Setup.Installed += installed =>
        {
            if (Setup.IsSaved) // otherwise the result is there to read until the user goes on
            {
                _ = ContinueAfterInstallAsync();
            }
        };
        Route.Changed += Setup.RouteChanged;
        _ = RunAsync();
    }

    /// <summary>Creates a splash that runs no checks, for UI snapshots and tests only.</summary>
    internal StartupViewModel(bool preview)
    {
        _ = preview;
        Route.Changed += Setup.RouteChanged;
    }

    private async Task RunAsync()
    {
        try
        {
            // Step 1: locate the wallet RPC binary (this reads Settings).
            Status = "Looking for monero-wallet-rpc…";
            string binary = AppServices.Instance.WalletRpcBinaryPath;
            try
            {
                string version = await MoneroDiagnostics.ProbeWalletRpcAsync(binary, _cts.Token);
                Detail = version;
                Log.Info("Startup: wallet-rpc OK: " + version);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Log.Warn("Startup: wallet-rpc check failed: " + ex.GetType().Name);

                // Every wallet needs it, so stop here and offer setup rather than let the user
                // reach a wallet screen that can only report it missing.
                Checking = false;
                Status = "monero-wallet-rpc is required.";
                Detail = ex is InvalidOperationException ? ex.Message : string.Empty; // why a file was refused
                NeedsBackend = true;
                CanContinue = true; // the user may still want to look around, or set it later in Settings
                await _backendReady.Task.WaitAsync(_cts.Token);
                NeedsBackend = false;
                Checking = true;
                Detail = "monero-wallet-rpc is in place.";
            }

            // Step 2: probe the configured node (this waits for monerod and does not start it).
            string daemon = AppServices.Instance.DefaultDaemonAddress;
            if (!string.IsNullOrWhiteSpace(daemon) && !AppServices.Instance.Settings.StayOffline)
            {
                (string? proxy, bool routed) = await RouteToNodeAsync(daemon);

                Status = "Reaching your node…";
                if (routed)
                {
                    await ReachNodeAsync(daemon, proxy);
                }
            }

            // A short pause so the splash does not flash by on a fast machine.
            await Task.Delay(500, _cts.Token);
            Finish();
        }
        catch (OperationCanceledException)
        {
            // the screen was left
        }
        catch (Exception ex)
        {
            Log.Error("Startup sequence error", ex);
            Finish();
        }
    }

    /// <summary>Asks the node for its height, up to five times, and says in Detail what came of it. A node with a certificate of
    /// its own is there, so it is not waited for.</summary>
    internal async Task ReachNodeAsync(string daemon, string? proxy)
    {
        for (int attempt = 0; attempt < 5 && !_cts.IsCancellationRequested; attempt++)
        {
            try
            {
                ulong height = await MoneroDiagnostics.ProbeDaemonAsync(daemon, proxy, _cts.Token);
                Detail = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Node answered · block {height:N0}");
                Log.Info($"Startup: node OK at height {height}");
                return;
            }
            catch (Exception ex)
            {
                if (await MoneroDiagnostics.ShowsItsOwnCertificateAsync(ex, daemon, proxy, _cts.Token))
                {
                    Detail = $"The node at {daemon} answers with a certificate that no authority confirms.";
                    Log.Info("Startup: the node answers with a certificate that no authority confirms.");
                    return;
                }

                Detail = $"Waiting for the node at {daemon}… (try {attempt + 1} of 5)";
                CanContinue = true; // do not make the user wait through every retry
                await Task.Delay(1500, _cts.Token);
            }
        }
    }

    /// <summary>Returns how the node is reached, or that it is not routed with the reason in Detail: built-in Tor that
    /// could not connect, or unreadable settings, which hold every node back until reviewed. In either case the next
    /// screen follows, as with a node that did not answer.</summary>
    internal async Task<(string? Proxy, bool Routed)> RouteToNodeAsync(string daemon)
    {
        TorController? tor = null;
        void ShowTor(object? sender, System.ComponentModel.PropertyChangedEventArgs e) => Detail = tor!.StatusText;
        if (AppServices.Instance.Settings.UseBuiltInTor && !AppServices.Instance.Settings.NeedsReview)
        {
            // With the built-in Tor, the node hears nothing until Tor has connected.
            Status = "Tor is connecting…";
            CanContinue = true;
            tor = AppServices.Instance.Tor;
            tor.PropertyChanged += ShowTor;
        }

        try
        {
            return (await AppServices.Instance.GetNetworkProxyAsync(daemon, _cts.Token), true);
        }
        catch (TorNotReadyException ex)
        {
            Detail = ex.Message;
            return (null, false);
        }
        finally
        {
            if (tor is not null)
            {
                tor.PropertyChanged -= ShowTor;
            }
        }
    }

    /// <summary>Ends the checks when the screen is left (it is never shown again). Settings opened over it can change the
    /// route, and the node must not be asked over the earlier one.</summary>
    internal void Leave() => _cts.Cancel();

    private int _finished; // only once, so Go on racing the Finish of RunAsync cannot raise Ready twice

    private void Finish()
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0)
        {
            return;
        }

        Checking = false;
        Status = "Ready";
        Ready?.Invoke();
        // _cts is deliberately not disposed here. Go on can race RunAsync, which still reads
        // _cts.Token afterwards, and a disposed source there would turn a harmless skip into a
        // logged startup error. One undisposed source per launch is the cheaper side of that trade.
    }

    /// <summary>Keeps the install result on screen for a moment before moving on, so the user sees
    /// what happened instead of the card simply disappearing.</summary>
    private async Task ContinueAfterInstallAsync()
    {
        try
        {
            await Task.Delay(2000, _cts.Token);
        }
        catch (OperationCanceledException)
        {
            return; // Go on was pressed, or Settings opened, in the meantime
        }

        _backendReady.TrySetResult();
    }

    /// <summary>Picks the user's own monero-wallet-rpc (the recommended route). It must answer
    /// --version like monero-wallet-rpc before it is saved. With a vault on this computer it is picked
    /// in Settings, behind the vault password, like any other program change.</summary>
    [RelayCommand]
    private async Task ChooseOwnCopyAsync()
    {
        if (VaultExists)
        {
            _cts.Cancel();
            Finish();
            SettingsRequested?.Invoke();
            return;
        }

        if (BrowseHandler is null)
        {
            return;
        }

        string? picked = await BrowseHandler();
        if (string.IsNullOrWhiteSpace(picked))
        {
            return;
        }

        ChooseResult = "Testing it…";
        try
        {
            if (AppServices.Instance.ChoiceProblem(picked, "This monero-wallet-rpc") is { } problem)
            {
                ChooseResult = problem;
                return;
            }

            // Just picked, so not yet held to a recorded hash; it is recorded now.
            string version = await MoneroDiagnostics.ProbeWalletRpcAsync(picked, verifyOwnCopy: false, _cts.Token);
            AppServices.Instance.PinProgram(picked);
            AppServices.Instance.Settings.WalletRpcBinaryPath = picked;
            ChooseResult = WalletRpcSetupViewModel.SaveUse();
            Log.Info("Startup: wallet-rpc chosen by the user: " + version);
            if (ChooseResult.Length == 0) // otherwise it is there to read until the user goes on
            {
                _backendReady.TrySetResult();
            }
        }
        catch (OperationCanceledException)
        {
            // the screen was left
        }
        catch (Exception ex)
        {
            ChooseResult = ex.Message;
        }
    }

    /// <summary>Lets the user go straight in when a check is slow or a node is not up
    /// yet.</summary>
    [RelayCommand]
    private void Continue()
    {
        _cts.Cancel();
        Finish();
    }

    public bool VaultExists => VaultStore.IsLockedHere(AppServices.Instance.VaultPath);
}
