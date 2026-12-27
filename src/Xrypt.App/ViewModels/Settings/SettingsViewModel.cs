using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Files;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

public sealed partial class SettingsViewModel : ViewModelBase
{
    [ObservableProperty] private string _walletRpcBinaryPath;
    [ObservableProperty] private string _defaultDaemonAddress;
    [ObservableProperty] private int _networkIndex;
    [ObservableProperty] private int _autoRefreshSeconds;
    [ObservableProperty] private int _autoLockMinutes;

    /// <summary>Gets or sets whether the scan of each wallet is kept between unlocks (the sync cache next to the
    /// vault; off by default).</summary>
    [ObservableProperty] private bool _keepSyncProgress;

    /// <summary>Gets or sets whether the wallet locks when the system locks the session or goes to
    /// sleep (Windows, Linux and macOS).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LockWhenSystemLocksShown))]
    private bool _lockWhenSystemLocks;

    /// <summary>Gets or sets the switch as shown: on only where the setting can work, so a system that reports neither a
    /// lock nor a sleep does not show a disabled switch in the on position. The saved setting itself is
    /// left as it is.</summary>
    public bool LockWhenSystemLocksShown
    {
        get => SystemLockSupported && LockWhenSystemLocks;
        set
        {
            if (SystemLockSupported)
            {
                LockWhenSystemLocks = value;
            }
        }
    }

    /// <summary>Gets whether the switch works: unless the system refused both registrations (or this is a system the
    /// program has no part for), it still locks for the one that works.</summary>
    public bool SystemLockSupported => ScreenLockMonitor.Available && !ScreenLockMonitor.NothingWorks;

    /// <summary>Gets whether something does not work (the system refused to report session locks, sleep, or both);
    /// <see cref="SystemLockProblem"/> shows below the setting then.</summary>
    public bool SystemLockFailed => ScreenLockMonitor.Failed || !ScreenLockMonitor.Available;

    /// <summary>Gets what the system refused, or on a system with no part for it, that only the idle time applies.</summary>
    public string SystemLockProblem => !ScreenLockMonitor.Available ? NoSystemLockText : ScreenLockMonitor.Problem ?? string.Empty;

    /// <summary>Follows the watch while Settings are visible, because it can stop working, and work again, at any
    /// time.</summary>
    internal void WatchSystemLock()
    {
        UnwatchSystemLock();
        ScreenLockMonitor.Changed += RefreshSystemLock;
        RefreshSystemLock();
    }

    internal void UnwatchSystemLock() => ScreenLockMonitor.Changed -= RefreshSystemLock;

    private void RefreshSystemLock()
    {
        OnPropertyChanged(nameof(SystemLockSupported));
        OnPropertyChanged(nameof(LockWhenSystemLocksShown));
        OnPropertyChanged(nameof(SystemLockFailed));
        OnPropertyChanged(nameof(SystemLockProblem));
    }

    /// <summary>Shown below the setting on a system the program has no lock watch for.</summary>
    internal const string NoSystemLockText = "This system does not report when it locks or sleeps. Xrypt locks only after the idle time set above.";

    /// <summary>Gets or sets the appearance: 0 dark (the default), 1 light, 2 as set in the operating
    /// system, 3 Monero (black and orange).</summary>
    [ObservableProperty] private int _themeMode;

    /// <summary>Gets or sets whether History shows the detailed ledger instead of two-line rows (<see
    /// cref="AppSettings.HistoryDetailed"/>).</summary>
    [ObservableProperty] private bool _historyDetailed;

    private static int ThemeModeOf(string? theme) => AppTheme.Normalize(theme) switch
    {
        AppTheme.Light => 1,
        AppTheme.System => 2,
        AppTheme.Monero => 3,
        AppTheme.Dreamland => 4,
        AppTheme.Regal => 5,
        AppTheme.Sinister => 6,
        _ => 0,
    };

    private string ThemeChoice => ThemeMode switch
    {
        1 => AppTheme.Light,
        2 => AppTheme.System,
        3 => AppTheme.Monero,
        4 => AppTheme.Dreamland,
        5 => AppTheme.Regal,
        6 => AppTheme.Sinister,
        _ => AppTheme.Dark,
    };

    [ObservableProperty] private string _binaryTestResult = string.Empty;
    [ObservableProperty] private bool _binaryTestOk;
    [ObservableProperty] private string _daemonTestResult = string.Empty;
    [ObservableProperty] private bool _daemonTestOk;
    [ObservableProperty] private string _savedMessage = string.Empty;

    /// <summary>Gets whether the save message reports a plain success (green); anything else (not
    /// saved, unsaved changes, a caveat) is shown as a warning. Every new message starts as a
    /// warning.</summary>
    [ObservableProperty] private bool _savedMessageOk;

    partial void OnSavedMessageChanged(string value) => SavedMessageOk = false;

    [ObservableProperty] private bool _busy;

    // Change password, which works the same for whichever wallet the current password opens. Field
    // characters are held in memory the app zeroes, never as strings.
    public SecretText CurrentPassword { get; } = new();
    public SecretText NewPassword { get; } = new();
    public SecretText NewPasswordConfirm { get; } = new();
    [ObservableProperty] private string _changePasswordResult = string.Empty;
    [ObservableProperty] private bool _changePasswordOk;

    /// <summary>Gets the strength of the new password as it is typed, the same feedback as on the
    /// create screen, so Change password cannot silently weaken the vault password.</summary>
    [ObservableProperty] private string _newPasswordStrength = string.Empty;

    // The meter next to it: 0 to 5 segments and a color band (weak, fair, strong), as on the create screen.
    [ObservableProperty] private int _newPasswordScore;
    [ObservableProperty] private bool _newPasswordIsFair;
    [ObservableProperty] private bool _newPasswordIsStrong;

    private void OnNewPasswordChanged()
    {
        ReadOnlySpan<char> value = NewPassword.Span;
        var (level, bits) = PasswordStrength.Evaluate(value);
        NewPasswordScore = (int)level;
        NewPasswordIsFair = level == StrengthLevel.Fair;
        NewPasswordIsStrong = level >= StrengthLevel.Strong;
        NewPasswordStrength = value.Length == 0
            ? string.Empty
            : level < PasswordStrength.MinimumAccepted
                ? "Easy to guess"
                : $"{CreateWalletViewModel.LevelName(level)} · roughly {bits.ToString("0", System.Globalization.CultureInfo.InvariantCulture)} bits";
    }

    // The eye in each password field (RevealButton) reveals its input; a field emptied by the code below is masked
    // again by the field itself, so the next input is not revealed.

    /// <summary>Discards everything typed into the password fields when another section opens and when Settings
    /// close. Input for a section is not kept for when the user returns to it.</summary>
    internal void ClearTypedPasswords()
    {
        CurrentPassword.Clear();
        NewPassword.Clear();
        NewPasswordConfirm.Clear();
        ConfirmPassword.Clear();
    }

    partial void OnSectionChanged(int value) => ClearTypedPasswords();

    // Optional SOCKS proxy (such as Tor) for the node traffic of the wallet backend.
    [ObservableProperty] private string _proxyAddress;

    // ---- Network route: 1 built-in Tor, 2 the user's own SOCKS proxy, 0 direct, 3 no connection ----

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TorSelected))]
    [NotifyPropertyChangedFor(nameof(ProxySelected))]
    private int _networkMode;

    public bool TorSelected => NetworkMode == 1;

    public bool ProxySelected => NetworkMode == 2;

    partial void OnNetworkModeChanged(int value)
    {
        SavedMessage = string.Empty;
        DaemonTestResult = string.Empty;
        PresetNodes = RemoteNodes.Grouped(withOnion: value != 0);
    }

    /// <summary>Gets the Tor instance of the app, with its live status, start and stop.</summary>
    public TorController Tor => AppServices.Instance.Tor;

    /// <summary>Gets the "Download &amp; install Tor" step.</summary>
    public TorSetupViewModel TorSetup { get; } = new();

    /// <summary>What Save says while the built-in Tor waits for a bridge choice; it goes once the choice is made.</summary>
    private const string SavedTorWaitsForBridges = "Settings are saved. Tor waits until you choose your bridges, or Not used, under Network & privacy.";

    /// <summary>Follows a saved route while a wallet is open. A restart could cut off a payment, so it keeps the route it started
    /// with, also while Tor is missing or waits, which would otherwise read as if nothing were sent meanwhile.</summary>
    private const string OpenWalletsStay = " Wallets that are open keep the connection they started with until you lock.";

    private const string LockToMove = " Lock and unlock to move them to the new one.";

    /// <summary>Gets the bridge panel of the Tor panel, which saves and applies its choice on its own; Save changes takes a
    /// choice left there along.</summary>
    public BridgeChoiceViewModel Bridges { get; } = new("Settings");

    /// <summary>Gets or sets an explicit tor binary (empty means the installed one, otherwise tor
    /// on PATH).</summary>
    [ObservableProperty] private string _torBinaryPath;

    [ObservableProperty] private string _torBinaryHint = string.Empty;

    [ObservableProperty] private string _torTestResult = string.Empty;

    [ObservableProperty] private bool _torTestOk;

    /// <summary>Gets or sets the file picker for the tor binary, supplied by the view.</summary>
    public Func<Task<string?>>? BrowseTorHandler { get; set; }

    private void RefreshTorHint()
    {
        string detected = TorInstalledOrOnPath();
        TorBinaryHint = detected.Length > 0
            ? "Detected Tor path: " + detected
            : "Tor not found. Install it below or enter the full path.";
    }

    private static string TorInstalledOrOnPath() =>
        Xrypt.Engine.Provisioning.TorInstaller.FindInstalledVerified(AppServices.Instance.TorInstallRoot)
        ?? ExecutableLocator.FindOnPath(Xrypt.Engine.Provisioning.TorInstaller.TorFileName, Environment.GetEnvironmentVariable("PATH"))
        ?? string.Empty;

    [RelayCommand]
    private async Task BrowseTorAsync()
    {
        if (BrowseTorHandler is not null && await BrowseTorHandler() is { } picked && !string.IsNullOrWhiteSpace(picked))
        {
            TorBinaryPath = picked;
        }
    }

    /// <summary>Runs the tor that would be used with --version, without starting it.</summary>
    [RelayCommand]
    private async Task TestTorAsync()
    {
        TorTestOk = false;
        TorTestResult = "Testing…";
        try
        {
            string path = string.IsNullOrWhiteSpace(TorBinaryPath)
                ? TorInstalledOrOnPath()
                : ExecutableLocator.ResolveConfigured(TorBinaryPath, Environment.GetEnvironmentVariable("PATH"));
            if (path.Length == 0)
            {
                TorTestResult = "No tor was found. Use Download & install below, or type the full path of your own.";
                return;
            }

            bool torSaved = string.Equals(TorBinaryPath?.Trim() ?? string.Empty, AppServices.Instance.Settings.TorBinaryPath, StringComparison.Ordinal);

            // A newly typed file has its location checked before anything runs it, as Save does.
            if (!torSaved && !string.IsNullOrWhiteSpace(TorBinaryPath) && AppServices.Instance.ChoiceProblem(path, "This tor") is { } torProblem)
            {
                TorTestResult = torProblem;
                return;
            }

            string version = await Xrypt.Engine.Tor.TorDiagnostics.ProbeTorAsync(path, verifyOwnCopy: torSaved || string.IsNullOrWhiteSpace(TorBinaryPath));
            TorTestOk = true;
            TorTestResult = $"OK: {version.TrimEnd('.')} ({path})";
        }
        catch (Exception ex)
        {
            TorTestResult = ex.Message;
        }
    }

    /// <summary>Starts or restarts Tor now with the saved settings.</summary>
    [RelayCommand]
    private async Task RestartTorAsync()
    {
        if (_holdsTor() is not null)
        {
            return; // the panel says to press its button first; a Tor that runs goes on
        }

        try
        {
            await Tor.RestartAsync();
        }
        catch (TorNotReadyException)
        {
            // Tor.StatusText already explains why.
        }
    }

    [RelayCommand]
    private Task StopTorAsync() => Tor.StopAsync();

    // Vault backup (export and restore of the encrypted vault file)
    [ObservableProperty] private string _backupResult = string.Empty;
    [ObservableProperty] private bool _backupOk;

    /// <summary>Gets or sets the save-file picker supplied by the view, which returns the destination
    /// path or null.</summary>
    public Func<string, Task<string?>>? ExportPickHandler { get; set; }

    /// <summary>Gets or sets the open-file picker supplied by the view, which returns the backup to
    /// restore or null.</summary>
    public Func<Task<string?>>? RestorePickHandler { get; set; }

    /// <summary>Gets whether restore is available. Replacing a vault under an open wallet is
    /// refused, so lock first. It deliberately does not require a vault to exist, because the main
    /// recovery case is a lost vault file with only the exported backup at hand.</summary>
    public bool CanRestoreVault { get; }

    /// <summary>Gets whether vault copies that a restore kept lie beside the vault and can be deleted here
    /// (<see cref="VaultStore.KeptCopies"/>). Only Settings opened with a password of this vault offer it, so it goes
    /// away with a restore: the copy stays at least until the restored vault has opened.</summary>
    [ObservableProperty] private bool _hasKeptCopies;

    /// <summary>The open profile when Settings were opened from an unlocked wallet. Password changes
    /// then go through its session and only ever change its own password.</summary>
    private readonly ProfileViewModel? _profile;

    /// <summary>Gets whether a vault exists for the password card and the export button to act
    /// on.</summary>
    [ObservableProperty] private bool _vaultExists = VaultStore.Exists(AppServices.Instance.VaultPath);

    /// <summary>Gets or sets the picked preset, which fills the node address and network
    /// below.</summary>
    [ObservableProperty] private RemoteNode? _selectedPreset;

    /// <summary>Gets the public node list. Its .onion nodes are listed while the route chosen below is Tor or a proxy.</summary>
    [ObservableProperty] private IReadOnlyList<object> _presetNodes = RemoteNodes.Grouped();

    /// <summary>Gets whether the default node is a plain http:// node on another computer, which gets the closable note
    /// under it.</summary>
    [ObservableProperty] private bool _showPlainHttpNote;

    partial void OnSelectedPresetChanged(RemoteNode? value)
    {
        if (value is null)
        {
            return;
        }

        DefaultDaemonAddress = value.Url;
        NetworkIndex = value.NetworkIndex;
        SavedMessage = string.Empty;
        DaemonTestResult = string.Empty;
    }

    /// <summary>Gets or sets the file picker supplied by the view, which returns the chosen path or
    /// null.</summary>
    public Func<Task<string?>>? BrowseHandler { get; set; }

    public event Action? Closed;

    [ObservableProperty] private string _defaultBinaryHint = string.Empty;

    /// <summary>Gets the "Download &amp; install" step for monero-wallet-rpc.</summary>
    public WalletRpcSetupViewModel Setup { get; } = new();

    /// <summary>Gets the informational version without build metadata, such as "1.0.0".</summary>
    public string AppVersion { get; } =
        (System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(SettingsViewModel).Assembly)
            ?.InformationalVersion ?? "").Split('+')[0];

    /// <summary>The remainder of the last lock (its final save may still be writing the
    /// vault).</summary>
    private readonly Task _closing;

    /// <param name="passwordChecked">Whether Settings were opened from the lock screen after the gate accepted a vault
    /// password.</param> <param name="lockedGuard">The wrong password counter used while no profile is open: the app
    /// counter, unless a check supplies one.</param>
    public SettingsViewModel(ProfileViewModel? profile = null, Task? closing = null, bool passwordChecked = false, AttemptLimiter? lockedGuard = null)
    {
        _profile = profile;
        _lockedGuard = lockedGuard ?? AppServices.Instance.AttemptLimiter;
        _closing = closing ?? Task.CompletedTask;
        _passwordChecked = passwordChecked;
        NewPassword.Changed += OnNewPasswordChanged;
        AppSettings s = AppServices.Instance.Settings;
        _walletRpcBinaryPath = s.WalletRpcBinaryPath;
        _defaultDaemonAddress = s.DefaultDaemonAddress;
        _networkIndex = s.DefaultNetworkIndex;
        _autoRefreshSeconds = s.AutoRefreshSeconds;
        _autoLockMinutes = s.AutoLockMinutes;
        _keepSyncProgress = s.KeepSyncProgress;
        _lockWhenSystemLocks = s.LockWhenSystemLocks;
        _themeMode = ThemeModeOf(s.Theme);
        _historyDetailed = s.HistoryDetailed;
        _proxyAddress = s.ProxyAddress;
        // A route the file did not give holds the default, which would show Direct; under review it starts from
        // built-in Tor instead, the choice of a new install, so a plain Save never turns a Tor or proxy user into a
        // direct one. A route the file stated, Direct included, is shown as it was.
        _networkMode = s.StayOffline ? 3 : s.UseBuiltInTor ? 1 : s.ProxyAddress.Trim().Length > 0 ? 2 : s.NeedsReview && s.RouteUnknown ? 1 : 0;
        _presetNodes = RemoteNodes.Grouped(withOnion: _networkMode != 0);
        _showPlainHttpNote = NodeProtections.IsPlainHttp(_defaultDaemonAddress);
        _torBinaryPath = s.TorBinaryPath;
        InitializeRates();
        RefreshTorHint();
        _holdsTor = () => NetworkMode == 1 && Bridges.HoldsTor() ? Bridges.Result : null;
        AppServices.Instance.BridgePanelHoldsTor = _holdsTor;
        Bridges.Changed += RefreshChanges;
        Bridges.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(BridgeChoiceViewModel.ChoicePending) && !Bridges.ChoicePending && SavedMessage.StartsWith(SavedTorWaitsForBridges, StringComparison.Ordinal))
            {
                // The choice was made on this screen, and the panel says so. An open wallet still does not go through Tor.
                (SavedMessage, SavedMessageOk) = SavedMessage.EndsWith(OpenWalletsStay, StringComparison.Ordinal)
                    ? ("Settings are saved." + OpenWalletsStay + LockToMove, true) : (string.Empty, false);
            }
        };
        TorSetup.Installed += installed =>
        {
            TorBinaryPath = string.Empty; // the newest install is used when the path is empty
            RefreshTorHint();
            TorTestOk = true;
            TorTestResult = $"OK: {installed.VersionLine.TrimEnd('.')} ({installed.Path})";
            Bridges.Refresh(); // the new install carries the transports
            if (AppServices.Instance.Settings.UseBuiltInTor && string.IsNullOrWhiteSpace(AppServices.Instance.Settings.TorBinaryPath) && _holdsTor() is null)
            {
                _ = RestartTorCommand.ExecuteAsync(null); // switch to the new tor
            }
        };
        CanRestoreVault = profile is null;
        RefreshKeptCopies(passwordOfThisVault: profile is not null || passwordChecked);
        RefreshBinaryHint();

        // A verified install becomes the configured path (the setup view model saved it), so it is
        // shown here at once with the result a Test would give.
        Setup.Installed += installed =>
        {
            WalletRpcBinaryPath = installed.Path;
            RefreshBinaryHint();
            BinaryTestOk = true;
            BinaryTestResult = $"OK: {installed.VersionLine} ({installed.Path})";
        };

        InitializeCompanion();

        if (AppSettings.RecoveredFromCorruptFile)
        {
            SavedMessage = AppSettings.RecoveredDescription + " No node is contacted until you review the choices here " +
                           "(Tor, proxy, programs, Enhanced Security) and save.";
        }
    }

    private void RefreshBinaryHint()
    {
        string detected = AppServices.Instance.ResolvedDefaultWalletRpcBinary;
        DefaultBinaryHint = detected.Length > 0
            ? "Detected path: " + detected
            : "monero-wallet-rpc not found. Install it below or browse for the executable.";
    }

    partial void OnWalletRpcBinaryPathChanged(string value)
    {
        SavedMessage = string.Empty;
        RefreshPasswordAsk();
    }

    partial void OnTorBinaryPathChanged(string value) => RefreshPasswordAsk();
    partial void OnDefaultDaemonAddressChanged(string value)
    {
        SavedMessage = string.Empty;
        ShowPlainHttpNote = NodeProtections.IsPlainHttp(value.Trim());
    }

    [RelayCommand]
    private async Task BrowseAsync()
    {
        if (BrowseHandler is null)
        {
            return;
        }

        string? picked = await BrowseHandler();
        if (!string.IsNullOrWhiteSpace(picked))
        {
            WalletRpcBinaryPath = picked;
        }
    }

    [RelayCommand]
    private async Task TestBinaryAsync()
    {
        Busy = true;
        BinaryTestOk = false;
        BinaryTestResult = "Testing\u2026";
        try
        {
            // Exactly what a launch would use: empty means automatic detection, and a bare name
            // means a PATH lookup.
            string path = string.IsNullOrWhiteSpace(WalletRpcBinaryPath)
                ? AppServices.Instance.ResolvedDefaultWalletRpcBinary
                : ExecutableLocator.ResolveConfigured(WalletRpcBinaryPath, Environment.GetEnvironmentVariable("PATH"));

            // A newly typed file is not yet held to a recorded hash; the saved one is.
            bool saved = string.Equals(WalletRpcBinaryPath?.Trim() ?? string.Empty, AppServices.Instance.Settings.WalletRpcBinaryPath, StringComparison.Ordinal);

            // It also has its location checked before anything runs it, as Save does.
            if (!saved && !string.IsNullOrWhiteSpace(WalletRpcBinaryPath) && AppServices.Instance.ChoiceProblem(path, "This monero-wallet-rpc") is { } rpcProblem)
            {
                BinaryTestResult = rpcProblem;
                return;
            }

            string version = await MoneroDiagnostics.ProbeWalletRpcAsync(path, verifyOwnCopy: saved || string.IsNullOrWhiteSpace(WalletRpcBinaryPath));
            BinaryTestOk = true;
            BinaryTestResult = $"OK: {version} ({path})";
        }
        catch (Exception ex)
        {
            BinaryTestOk = false;
            BinaryTestResult = ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    private async Task TestDaemonAsync()
    {
        Busy = true;
        DaemonTestOk = false;
        DaemonTestResult = "Reaching the node…";
        string node = DefaultDaemonAddress;
        string? proxy = null;
        try
        {
            if (NetworkMode == 3 || AppServices.Instance.Settings.StayOffline)
            {
                DaemonTestResult = NetworkMode == 3
                    ? "No connection is selected, so no node is contacted."
                    : "No connection is still in use. Save this choice first, then test the node.";
                return;
            }

            // The probe uses the route as currently set on this screen, saved or not, because the
            // test must use the route the wallet will actually use: a node on this computer
            // directly, any other only through the chosen route, and not at all while the chosen
            // proxy is missing.
            NodeProbe route = NodeProbe.ForUnsavedSettings(NetworkMode, ProxyAddress, node);
            if (route.StartBuiltInTor && _holdsTor() is { } waits)
            {
                DaemonTestResult = waits; // the test would start Tor without the bridges on screen
                return;
            }

            proxy = route.StartBuiltInTor ? await Tor.EnsureStartedAsync() : route.Proxy;
            ulong height = await MoneroDiagnostics.ProbeDaemonAsync(node, proxy);
            DaemonTestOk = true;
            DaemonTestResult = $"OK: the node is at height {height}.";
        }
        catch (Exception ex)
        {
            DaemonTestOk = false;
            DaemonTestResult = await MoneroDiagnostics.ShowsItsOwnCertificateAsync(ex, node, proxy)
                ? "The node answers with a certificate that no authority confirms, so nothing proves who is answering. " +
                  "Wallets can still use it. Pin the certificate once a wallet is open, in Manage wallet, Name & node."
                : ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (DestroyConfirm.IsOpen)
        {
            return; // the question over the screen is answered first
        }

        SavedMessage = string.Empty; // so a message the user closed returns when this save says it again

        if (Busy)
        {
            // A password change, a restore or a test is under way. The password check of a save would read the vault
            // while it changes, and its end would clear Busy under the task still running.
            SavedMessage = "Wait for the task under way to finish, then save again.";
            return;
        }

        // The form stays live while a question is answered and the password checked below, so everything from here on goes
        // by this copy: what is checked is what is saved. A later change stays on screen as unsaved.
        FormChoices form = ReadForm();

        // Validated before saving, because a saved bad value would later surface as a generic
        // waiting-for-node state with no hint that Settings are the cause.
        string daemon = form.Daemon;
        if (daemon.Length > 0 && !DaemonAddress.IsValid(daemon))
        {
            SavedMessage = "The default node needs a valid http(s) URL, for example http://127.0.0.1:18081. Not saved.";
            return;
        }

        string proxy = form.Proxy;
        if (form.Route == 2 && proxy.Length == 0)
        {
            SavedMessage = "Type your SOCKS proxy as IP address:port (for example 127.0.0.1:9050), or pick another option. Not saved.";
            return;
        }

        if (form.Route == 2 && !IsValidProxy(proxy))
        {
            SavedMessage = "A proxy is written IP address:port (127.0.0.1:9050 for Tor, for example). Not saved.";
            return;
        }

        if (RatesNeedProvider)
        {
            SavedMessage = "Pick a price service under Price rates, or turn them off. Not saved.";
            return;
        }

        string torPath = form.TorProgram;

        // A program that other accounts could replace is not saved as the program to run.
        string rpcPath = ExecutableLocator.ResolveConfigured(form.WalletRpc, Environment.GetEnvironmentVariable("PATH"));
        string torResolved = ExecutableLocator.ResolveConfigured(torPath, Environment.GetEnvironmentVariable("PATH"));
        bool rpcChosen = WalletRpcChanged;
        bool torChosen = TorChanged;
        if (rpcChosen && AppServices.Instance.ChoiceProblem(rpcPath, "This monero-wallet-rpc") is { } rpcProblem)
        {
            SavedMessage = rpcProblem + " Not saved.";
            return;
        }

        if (torChosen && AppServices.Instance.ChoiceProblem(torResolved, "This tor") is { } torProblem)
        {
            SavedMessage = torProblem + " Not saved.";
            return;
        }

        // Bridges left in the panel are saved with the route, before Tor starts: it would connect without them otherwise.
        BridgeChoiceViewModel.CheckedChoice? bridges = null;
        if (form.Route == 1 && Bridges.Differs)
        {
            bridges = Bridges.Check(torPath.Length > 0 ? torResolved : TorInstalledOrOnPath());
            if (bridges is null)
            {
                SavedMessage = Bridges.Result.Split('\n')[0] + " Not saved.";
                return;
            }
        }

        bool needsPassword = SaveNeedsPassword;

        // Automatic destroy is switched on with the count the user agreed to, not a count changed after
        // the question.
        if (LockoutDirty && !await ConfirmFinalDestroyCountAsync())
        {
            SavedMessage = "Automatic destroy stayed off. No change was saved.";
            SavedMessageOk = false;
            return;
        }

        // Switching Enhanced Security off, or switching to another monero-wallet-rpc or tor, needs the
        // password; without it nothing is saved.
        if (needsPassword && await CheckConfirmPasswordAsync() is { } refused)
        {
            SavedMessage = refused;
            ConfirmRefused?.Invoke();
            return;
        }

        // A failed save puts every value back: this run would otherwise connect, lock and start programs in ways that
        // settings.json does not say, and the next save of anything else would write them. A retry still sees the changes.
        (bool Offline, bool Tor, string Proxy) routeBefore = AppServices.Instance.SavedRoute;
        Action putBack = AppServices.Instance.Settings.Remember(rpcPath, torResolved);
        bool saved = false;
        try
        {
            AppSettings s = AppServices.Instance.Settings;
            s.WalletRpcBinaryPath = form.WalletRpc;
            s.DefaultDaemonAddress = form.Daemon;
            s.DefaultNetworkIndex = form.Network;
            s.AutoRefreshSeconds = form.RefreshSeconds;
            s.AutoLockMinutes = form.LockMinutes;
            string torPathBefore = s.TorBinaryPath;
            s.StayOffline = form.Route == 3;
            if (!s.StayOffline)
            {
                // No connection leaves the route of before in the file, for when a connection is wanted again.
                s.ProxyAddress = form.Route == 2 || (form.Route == 1 && IsValidProxy(proxy)) ? proxy : string.Empty; // an unused one that is not valid is not kept
                s.UseBuiltInTor = form.Route == 1;
            }

            if (bridges is not null)
            {
                BridgeChoiceViewModel.Put(bridges, s);
            }

            s.TorBinaryPath = torPath;
            s.FiatRatesEnabled = form.Rates;
            s.FiatProvider = form.RateProvider;
            s.FiatCurrency = form.RateCurrency;

            // The chosen files are recorded as they are now and later run only while they still match
            // (ReleaseVerifier).
            if (rpcChosen && Path.IsPathFullyQualified(rpcPath) && File.Exists(rpcPath))
            {
                AppServices.Instance.PinProgram(rpcPath);
            }

            if (torChosen && Path.IsPathFullyQualified(torResolved) && File.Exists(torResolved))
            {
                AppServices.Instance.PinProgram(torResolved);
            }

            _pinnedFileChanged.Clear();
            s.CompanionSavesSiteNames = form.SiteNames;
            bool syncWasKept = s.KeepSyncProgress;
            s.KeepSyncProgress = form.KeepSync;
            s.LockWhenSystemLocks = form.LockWithSystem;
            bool themeChanged = AppTheme.Normalize(s.Theme) != form.Theme;
            s.Theme = form.Theme;
            bool layoutChanged = s.HistoryDetailed != form.HistoryDetailed;
            s.HistoryDetailed = form.HistoryDetailed;
            SaveEnhancedSecurity(s, form.Enhanced, out bool enhancedChanged);
            AppServices.Instance.SaveSettingsConfirmed(); // badly read settings now belong to the user
            saved = true;
            AppServices.Instance.Rates.Refresh(); // the header reads the price choice again
            if (layoutChanged)
            {
                AppServices.Instance.RaiseHistoryLayoutChanged();
            }
            if (themeChanged)
            {
                AppTheme.ApplyAndPreview(s.Theme);

                // Colors supplied by converters (test results, the save message) were chosen when their
                // bindings last ran, so every binding is read again to pick up the new theme.
                OnPropertyChanged(string.Empty);
            }

            AppServices.Instance.EndTrafficOf(routeBefore);
            Setup.RouteChanged();
            TorSetup.RouteChanged();
            if (bridges is not null)
            {
                Bridges.ShowSaved(bridges);
            }

            ApplyTorSetting(form.Route == 1, routeBefore.Tor, torPathBefore != torPath || bridges is not null);
            Bridges.Refresh(); // the review is over, and the tor in use may be another
            AfterSave(enhancedChanged);
            if (syncWasKept && !form.KeepSync)
            {
                // Switched off, so the kept progress is removed now (overwritten, then deleted) off the
                // UI thread.
                string vault = AppServices.Instance.VaultPath;
                _ = Task.Run(() => ScanCache.Delete(vault));
            }

            // Any clamped value is written back to the fields, unless one was changed since.
            AutoRefreshSeconds = AutoRefreshSeconds == form.RefreshSeconds ? s.AutoRefreshSeconds : AutoRefreshSeconds;
            AutoLockMinutes = AutoLockMinutes == form.LockMinutes ? s.AutoLockMinutes : AutoLockMinutes;
            RefreshChanges(); // what is on screen is now what is saved
            bool torMissing = form.Route == 1 && TorInstalledOrOnPath().Length == 0 && torPath.Length == 0;
            bool bridgesPending = form.Route == 1 && s.BridgesUnknown;
            bool walletsStay = _profile is not null && routeBefore != AppServices.Instance.SavedRoute; // in both directions
            SavedMessage =
                torMissing ? "Settings are saved. Tor is not installed yet: use Download & install under Network & privacy." + (walletsStay ? OpenWalletsStay : string.Empty)
                : bridgesPending ? SavedTorWaitsForBridges + (walletsStay ? OpenWalletsStay : string.Empty)
                : walletsStay && s.StayOffline ? "Settings are saved. Wallets that are open stay connected until you lock. Lock now to cut their connection."
                : walletsStay ? "Settings are saved." + OpenWalletsStay + LockToMove
                : "Settings are saved.";
            SavedMessageOk = !torMissing && !bridgesPending;
            Log.Info("Settings saved.");
        }
        catch (Exception ex)
        {
            if (!saved)
            {
                putBack();
            }

            SavedMessage = "Settings could not be saved: " + ex.Message;
            Log.Error("Saving settings failed", ex);
        }

        if (!saved)
        {
            return; // settings.json was not written, so the card is not applied either, and Save tries both again
        }

        // attempts.json, next to settings.json, is written only after that file. A failure leaves the card unsaved
        // (Save tries again) and says so, while the rest stays saved and applied.
        try
        {
            SaveLockout(form.Slowdown, form.DestroyAfter);
            RefreshPasswordAsk(); // a destroy change that is now saved no longer asks for the password
            RefreshChanges();
        }
        catch (Exception ex)
        {
            Log.Error("Saving the wrong-password choices failed", ex);
            SavedMessage = LockoutNotSaved;
            SavedMessageOk = false;
        }
    }

    /// <summary>Every choice that waits for Save changes, as it was when Save was pressed (the bridges apart).</summary>
    private sealed record FormChoices(string WalletRpc, string Daemon, int Network, int RefreshSeconds, int LockMinutes, int Route, string Proxy,
        string TorProgram, bool Rates, string RateProvider, string RateCurrency, bool SiteNames, bool KeepSync, bool LockWithSystem, string Theme,
        bool HistoryDetailed, bool Enhanced, int Slowdown, int DestroyAfter);

    private FormChoices ReadForm() => new(Typed(WalletRpcBinaryPath), Typed(DefaultDaemonAddress), NetworkIndex, AutoRefreshSeconds, AutoLockMinutes, NetworkMode,
        Typed(ProxyAddress), Typed(TorBinaryPath), FiatRatesEnabled, ChosenFiatProvider?.Id ?? string.Empty, ChosenFiatCurrency, CompanionSavesSiteNames,
        KeepSyncProgress, LockWhenSystemLocks, ThemeChoice, HistoryDetailed, EnhancedSecurity, LockoutSlowdown, LockoutDestroyAfter);

    [RelayCommand]
    private async Task ChangePasswordAsync()
    {
        if (Busy)
        {
            return; // two operations that change the vault never interleave, to avoid a lost update
        }

        ChangePasswordResult = string.Empty;
        ChangePasswordOk = false;

        if (CurrentPassword.IsEmpty || NewPassword.IsEmpty)
        {
            ChangePasswordResult = "Type your current password and a new one.";
            return;
        }

        if (NewPassword.Length < 8)
        {
            // The same minimum as at vault creation, so this path cannot quietly weaken the vault.
            ChangePasswordResult = "The new password needs at least 8 characters.";
            return;
        }

        if (PasswordStrength.Evaluate(NewPassword.Span).level < PasswordStrength.MinimumAccepted)
        {
            ChangePasswordResult = "Choose a longer password rated Fair or better.";
            return;
        }

        if (!NewPassword.SameAs(NewPasswordConfirm))
        {
            ChangePasswordResult = "The two new passwords are different.";
            return;
        }

        if (NewPassword.SameAs(CurrentPassword))
        {
            ChangePasswordResult = "The new password has to be different from the current one.";
            return;
        }

        BeginVaultWork();
        char[]? heldCurrent = null, heldNext = null; // zeroed in the finally, also when a failure comes before the change takes them
        try
        {
            char[] curChars = CurrentPassword.ToPinnedArray();
            heldCurrent = curChars;
            char[] nextChars = NewPassword.ToPinnedArray();
            heldNext = nextChars;
            CurrentPassword.Clear();
            NewPassword.Clear();
            NewPasswordConfirm.Clear();
            if (_profile is null)
            {
                // On the unlock screen, the last save of a lock could otherwise land after this
                // rewrite and restore the old password after "The password is changed." was shown.
                await _closing;
            }

            // Argon2id with these parameters takes seconds, so it runs off the UI thread and the
            // window never looks frozen (a user who kills an apparently frozen app during the
            // rewrite is the case the atomic vault write survives, not one to provoke). With a
            // wallet open, the open session changes only its own password, whichever password
            // opened it. From the unlock screen, it changes the profile the current password opens.
            // The wording below is the same either way, because a rule or message that differed
            // would tell a coercer holding the duress password that another wallet exists.
            PasswordCheck changed = _profile is not null
                ? await _profile.ChangePasswordAsync(curChars, nextChars)
                : await Task.Run(() =>
                {
                    // Ownership of the password characters is taken first (FromPassword zeroes
                    // them), so a Load that throws cannot leave the passwords on the heap.
                    using var cur = PinnedSecret.FromPassword(curChars);
                    using var next = PinnedSecret.FromPassword(nextChars);
                    VaultStore mgr = VaultStore.Load(AppServices.Instance.VaultPath);
                    return mgr.ChangePassword(cur, next, _lockedGuard);
                });
            DestroyIfDue(changed);

            if (changed.IsRight)
            {
                ChangePasswordOk = true;
                ChangePasswordResult = "The password is changed.";
                AppServices.Instance.AttemptLimiter.ForgetRefused(); // a password refused earlier may be this one now
                Log.Info("Vault password changed.");
            }
            else
            {
                ChangePasswordOk = false;
                ChangePasswordResult = _profile is not null
                    ? WrongPasswords.Refusal("Wrong password.", changed)
                    : WrongPasswords.SharedCountRefusal("Wrong password.", changed); // the lock screen's count, told as the gate tells it
            }
        }
        catch (ArgumentException ex)
        {
            // for example, the new password is not usable for this vault (kept neutral on purpose)
            ChangePasswordOk = false;
            ChangePasswordResult = ex.Message;
        }
        catch (ObjectDisposedException)
        {
            // The open wallet locked while this ran (idle lock, or from elsewhere), so nothing changed.
            ChangePasswordOk = false;
            ChangePasswordResult = "The vault locked before the password was changed. Unlock it and try again.";
        }
        catch (Exception ex)
        {
            ChangePasswordOk = false;
            ChangePasswordResult = "The password could not be changed: " + ex.Message;
            Log.Error("Change password failed", ex);
        }
        finally
        {
            if (heldCurrent is not null)
            {
                Array.Clear(heldCurrent);
            }

            if (heldNext is not null)
            {
                Array.Clear(heldNext);
            }

            EndVaultWork();
        }
    }

    // ---- Vault backup ----

    /// <summary>Copies the encrypted vault file to a location the user picks. The copy is exactly
    /// as strong as the vault (Argon2id and AES-256-GCM), but it also survives a later duress wipe,
    /// so it must be kept where a coercer cannot find it.</summary>
    [RelayCommand]
    private async Task ExportVaultAsync()
    {
        BackupResult = string.Empty;
        BackupOk = false;

        if (!VaultExists || ExportPickHandler is null)
        {
            BackupResult = "No vault exists to export.";
            return;
        }

        try
        {
            string? dest = await ExportPickHandler($"xrypt-backup-{DateTime.Now:yyyyMMdd}.dat");
            if (string.IsNullOrWhiteSpace(dest) || _left)
            {
                return; // canceled, or these Settings are gone
            }

            await _closing; // the last save of a lock belongs in the backup
            if (_left)
            {
                return;
            }

            // In the background, because the read waits for a save that is running and the disk of the copy can be slow, while
            // the message of a sleep must still be answered here.
            string vaultPath = AppServices.Instance.VaultPath;
            byte[] bytes = await Task.Run(() => VaultStore.ReadForBackup(vaultPath)); // a damaged vault is never exported as a backup
            if (_left)
            {
                return;
            }

            // Mode 0600 like the vault itself, written whole before it takes the name, and never over the vault.
            await Task.Run(() => VaultExport.Write(bytes, vaultPath, dest));
            BackupOk = true;
            BackupResult = "The encrypted vault backup is saved. Keep it in a safe place: your password still " +
                           "protects it, but whoever has the file can try to guess the password.";
            // This is not logged, because a log line proving that a backup exists outlives a later
            // duress wipe and gives a coercer exactly the lead the wipe is meant to remove.
        }
        catch (Exception ex)
        {
            BackupResult = "The backup could not be exported: " + ex.Message;
        }
    }

    private void RefreshKeptCopies(bool passwordOfThisVault) =>
        HasKeptCopies = passwordOfThisVault && VaultExists && VaultStore.KeptCopies(AppServices.Instance.VaultPath).Count > 0;

    /// <summary>Overwrites and deletes the vault copies that restores kept, after asking. Not logged, for the same
    /// deniability reason as the export.</summary>
    [RelayCommand]
    private async Task DeleteKeptCopiesAsync()
    {
        if (Busy || !HasKeptCopies || DestroyConfirm.IsOpen)
        {
            return;
        }

        BackupResult = string.Empty;
        BackupOk = false;
        string vaultPath = AppServices.Instance.VaultPath;
        int count = VaultStore.KeptCopies(vaultPath).Count;
        if (count == 0)
        {
            HasKeptCopies = false; // removed in the file manager meanwhile
            return;
        }

        if (!await DestroyConfirm.AskKeptCopiesAsync(count) || Busy || _left)
        {
            return;
        }

        BeginVaultWork();
        try
        {
            await _closing; // the last save of a lock may still be writing the vault
            if (_left)
            {
                return; // these Settings are gone, and nobody would read the result
            }

            await Task.Run(() => VaultStore.DeleteKeptCopies(vaultPath));
            BackupOk = true;
            BackupResult = "The kept copies are deleted.";
        }
        catch (Exception ex)
        {
            BackupResult = "The kept copies could not be deleted: " + ex.Message;
        }
        finally
        {
            RefreshKeptCopies(passwordOfThisVault: true);
            EndVaultWork();
        }
    }

    /// <summary>Replaces the live vault with an exported backup, offered only while no wallet is
    /// unlocked. The replaced vault is kept next to the original with a timestamp until the user
    /// deletes it, so a bad restore can be reversed.</summary>
    [RelayCommand]
    private async Task RestoreVaultAsync()
    {
        if (Busy)
        {
            return; // never interleaves with an operation that changes the vault
        }

        BackupResult = string.Empty;
        BackupOk = false;

        if (RestorePickHandler is null)
        {
            return;
        }

        Busy = true;
        try
        {
            await RestoreVaultCoreAsync();
        }
        finally
        {
            EndVaultWork();
        }
    }

    private async Task RestoreVaultCoreAsync()
    {

        if (!CanRestoreVault)
        {
            BackupResult = "Lock the vault first, then restore the backup.";
            return;
        }

        string vaultPath = AppServices.Instance.VaultPath;
        string? kept = null, keptCopy = null;
        string tmp = vaultPath + ".tmp";
        bool wroteTemporary = false;
        try
        {
            string? source = RestorePickHandler is { } pick ? await pick() : null;
            if (string.IsNullOrWhiteSpace(source) || _left)
            {
                return; // canceled, no picker supplied, or these Settings are gone and a wallet may be open by now
            }

            BeginVaultWork(); // not while the dialog is open: Settings can be left then
            byte[] bytes = VaultImage.ReadFile(source);
            VaultImage.Deserialize(bytes); // validated before the live vault is touched
            await _closing; // the last save of a lock must not land on the restored file
            if (_left)
            {
                return;
            }

            // The replacement is written durably first (flushed to disk), followed by a single
            // atomic swap, as VaultStore.Persist does. The live vault path holds either the old or
            // the new vault, even across a crash or power loss; a stop between the two renames of
            // ReplaceFile leaves it empty, and the next start puts the new vault back from .tmp.
            VaultStore.RecoverBeforeRestore(vaultPath); // a vault that lost its name is put back, and then kept below
            VaultExists |= VaultStore.Exists(vaultPath); // it stays there if the restore fails
            VaultStore.FinishPendingDuressWorkBeforeRestore(vaultPath); // the vault kept below must not hold what a duress unlock wiped
            VaultStore.DiscardTemporary(vaultPath); // a vault a write cut short left there is overwritten, not truncated
            keptCopy = VaultStore.KeepRecoveryOfMissingVault(vaultPath); // the copy may be newer than the backup
            using (FileStream fs = RestrictedFiles.OpenWrite(tmp))
            {
                wroteTemporary = true;
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            if (File.Exists(vaultPath))
            {
                // A name no file has yet: the swap replaces whatever already has the name under which it
                // keeps the old vault, and that could be a copy kept by an earlier restore, or, after an
                // interrupted restore, the live vault under a second name.
                kept = VaultStore.UnusedReplacedPath(vaultPath);
                VaultStore.DiscardRecovery(vaultPath);
                File.Replace(tmp, vaultPath, kept);
            }
            else
            {
                File.Move(tmp, vaultPath);
            }

            VaultExists = true;
            AppServices.Instance.AttemptLimiter.ForgetRefused(); // another vault, which a password refused earlier may open
            RefreshKeptCopies(passwordOfThisVault: false);
            BackupOk = true;
            BackupResult = (kept ?? keptCopy) is not { } earlier
                ? "The backup is restored. Close Settings to open it."
                : $"The backup is restored. Close Settings to open it. The vault it replaced is kept as {Path.GetFileName(earlier)}. " +
                  "Someone who finds both files can see which parts of the vault changed since. " +
                  "Once the restored vault opens, you can delete the kept copy here.";
            // Not logged, for the same deniability reason as the export.
        }
        catch (InvalidDataException)
        {
            BackupResult = "This file is not a readable Xrypt vault backup.";
        }
        catch (Exception ex)
        {
            // A failed restore must never leave the user without a vault, so the original is put
            // back.
            string recovery = TryRollbackRestore(vaultPath, kept, wroteTemporary);
            VaultStore.PutRecoveryBack(vaultPath, keptCopy);
            BackupResult = "The backup could not be restored: " + ex.Message + recovery;
        }
    }

    /// <summary>Rolls back a failed restore where possible and returns a note for the UI. The temporary file goes only when
    /// this restore wrote it (<paramref name="wroteTemporary"/>); an earlier one can be the last copy of a vault.</summary>
    private static string TryRollbackRestore(string vaultPath, string? kept, bool wroteTemporary)
    {
        if (wroteTemporary)
        {
            VaultStore.DiscardTemporary(vaultPath); // overwritten, not only unlinked: it holds a whole vault
        }

        if (kept is null || File.Exists(vaultPath))
        {
            return string.Empty; // nothing was moved aside, or the live vault survived
        }

        try
        {
            File.Move(kept, vaultPath);
            return " The vault you had is unchanged.";
        }
        catch
        {
            return $" The vault you had is kept as {Path.GetFileName(kept)} " +
                   "in the data folder. Rename it back to wallets.dat to get it back.";
        }
    }

    // ---- Official source ----

    /// <summary>Gets the official address as it reads on screen, so a user can compare it with where a download came from.</summary>
    public string OfficialSourceText => Xrypt.Engine.OfficialSource.RepositoryText;

    /// <summary>Opens the official repository in the default browser. Only the address fixed in the code is ever opened.</summary>
    [RelayCommand]
    private void OpenOfficialSource() => OpenOfficial(Xrypt.Engine.OfficialSource.RepositoryUrl);

    /// <summary>Opens <paramref name="url"/> in the default browser when it is one of the official addresses fixed in the
    /// code, and nothing otherwise.</summary>
    private void OpenOfficial(string url)
    {
        try
        {
            if (!Xrypt.Engine.OfficialSource.IsOfficial(url))
            {
                return;
            }

            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = url,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            SavedMessage = "The page could not be opened: " + ex.Message;
        }
    }

    // ---- Folder shortcuts ----

    [RelayCommand]
    private void OpenDataFolder() => OpenFolder(AppServices.Instance.DataDirectory);

    [RelayCommand]
    private void OpenLogsFolder() => OpenFolder(AppServices.Instance.LogsDirectory);

    private void OpenFolder(string path)
    {
        try
        {
            Directory.CreateDirectory(path);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = path,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            SavedMessage = "The folder could not be opened: " + ex.Message;
        }
    }

    /// <summary>Starts, restarts or stops the built-in Tor to match the settings just
    /// saved.</summary>
    private void ApplyTorSetting(bool on, bool wasOn, bool changed)
    {
        if (on)
        {
            if (!wasOn || changed || Tor.State is TorState.Off or TorState.Failed)
            {
                _ = RestartTorCommand.ExecuteAsync(null);
            }
        }
        else if (Tor.State != TorState.Off)
        {
            _ = StopTorLoggedAsync();
        }
    }

    /// <summary>Stops Tor without awaiting it here, while making sure a failure is still
    /// observed.</summary>
    private async Task StopTorLoggedAsync()
    {
        try
        {
            await Tor.StopAsync();
        }
        catch (Exception ex)
        {
            Log.Warn("Stopping built-in Tor failed: " + ex.GetType().Name);
        }
    }

    /// <summary>Returns whether the text is IP address:port with a valid port, the only form the --proxy
    /// option of monero-wallet-rpc accepts. The node test asks the same question (<see
    /// cref="NodeProbe"/>), so Save and Test cannot disagree.</summary>
    private static bool IsValidProxy(string proxy) => NodeProbe.IsSocksHostPort(proxy);

    /// <summary>Closes after a warning, so a single click never discards unsaved changes.</summary>
    [RelayCommand]
    private void Close()
    {
        if (!VaultWork.IsCompleted)
        {
            SavedMessage = string.Empty; // so a message the user closed returns
            SavedMessage = WaitToClose;
            return;
        }

        if (!CloseWarned && HasUnsavedChanges())
        {
            CloseWarned = true;
            SavedMessage = UnsavedWarning;
            return;
        }

        ClearTypedPasswords();
        Closed?.Invoke();
    }

    /// <summary>Gets whether a field differs from the saved settings (immediate actions such as
    /// starting Tor or changing the password are not fields).</summary>
    internal bool HasUnsavedChanges() => IsDirty;
}
