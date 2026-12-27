using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Represents one account of the open wallet in the account picker.</summary>
public sealed partial class AccountChoice : ObservableObject
{
    public AccountChoice(uint index, string label)
    {
        Index = index;
        _label = label;
    }

    public uint Index { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Name))]
    [NotifyPropertyChangedFor(nameof(Display))]
    private string _label;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Display))]
    private string _balanceText = string.Empty;

    private ulong? _balance;

    /// <summary>Gets the balance of the account from the last fetch (atomic units, as wallet-rpc reports it), shown or
    /// masked.</summary>
    internal void SetBalance(ulong atomic, bool hide)
    {
        _balance = atomic;
        Mask(hide);
    }

    /// <summary>Shows or masks the balance without waiting for a refresh.</summary>
    internal void Mask(bool hide) =>
        BalanceText = _balance is not { } balance ? string.Empty : hide ? "●●●●●" : XmrAmount.Format(balance) + " XMR";

    public string Name => Label.Length > 0 ? Label : Index == 0 ? "Primary account" : $"Account #{Index}";

    public string Display => BalanceText.Length > 0 ? $"{Name} · {BalanceText}" : Name;

    public override string ToString() => Name;
}

/// <summary>Represents one open wallet with its own monero-wallet-rpc backend, balance, sync state, the six tabs
/// (Receive, Send, History, Contacts, Tools, Coins) and the Manage sheet. The parts live in the
/// WalletViewModel.*.cs files. It belongs to a <see cref="ProfileViewModel"/>, which owns the vault
/// session (saving), the contacts and the idle lock.</summary>
public sealed partial class WalletViewModel : ViewModelBase, IAsyncDisposable
{
    private readonly ProfileViewModel _profile;
    private readonly WalletCredentials _secrets;
    private MoneroWalletService _wallet;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private Task? _autoRefreshLoop;
    private Task? _nodeWatchLoop;

    /// <summary>The backend start or restart in progress. A lock waits for it to end before releasing what it uses;
    /// once canceled it ends at its next step and opens nothing after the lock.</summary>
    private Task _starting = Task.CompletedTask;
    private bool _disposed;
    private bool _foreground;
    /// <summary>When the refresh loop runs next, on <see cref="Clock"/>, so a clock set back cannot postpone
    /// it.</summary>
    private long _nextRefresh = SteadyClock.Now();

    /// <summary>Gets or sets the time source for the schedules here (<see cref="SteadyClock"/>); a check can supply its
    /// own.</summary>
    internal Func<long> Clock { get; set; } = SteadyClock.Now;

    /// <summary>Counts the refresh-now requests (an account switch, the wallet coming on screen). A refresh that
    /// started before the latest request writes nothing, and the loop then leaves the deadline at now.</summary>
    private int _refreshRequest;

    /// <summary>The files the last backend left, for the next one to resume from (a restart for a new
    /// route). They stay until that one has opened, so a lock or a failed start before that loses no scan.</summary>
    private WalletFiles? _resume;

    /// <summary>Where the scan of this session started when the wallet resumed from kept files (0
    /// otherwise); sync progress counts from there.</summary>
    private ulong _scanFrom;

    public WalletViewModel(ProfileViewModel profile, WalletCredentials secrets)
        : this(profile, secrets, startBackend: true)
    {
    }

    private WalletViewModel(ProfileViewModel profile, WalletCredentials secrets, bool startBackend, SecureWalletSession? secure = null)
    {
        _profile = profile ?? throw new ArgumentNullException(nameof(profile));
        _secrets = secrets ?? throw new ArgumentNullException(nameof(secrets));
        _secure = secure; // before the start below, because a secure wallet opens with what was typed, never with the vault content
        HoldSecureFolder();
        _wallet = AppServices.Instance.CreateWalletService(proxy: null); // replaced once the route is known
        Accounts.Add(new AccountChoice(0, AccountLabel(0)));
        _selectedAccount = Accounts[0];
        _nodeAddress = secrets.DaemonAddress;
        _renameText = secrets.Name;
        AppServices.Instance.Tor.PropertyChanged += OnTorChanged;
        AppServices.Instance.Rates.Changed += OnRatesChanged;
        AppServices.Instance.HistoryLayoutChanged += OnHistoryLayoutChanged;
        RefreshFiat();
        _waitsForAddresses = startBackend; // a screen without a backend (previews, checks) has nothing to wait for
        ExtraRecipients.CollectionChanged += OnExtraRecipientsChanged;
        ShowPaymentsToCheck();
        if (startBackend)
        {
            _starting = InitializeAsync();
        }
    }

    /// <summary>Starts the backend of a screen created without one, as the constructor does (for the
    /// checks).</summary>
    internal Task StartForCheck() => _starting = InitializeAsync();

    /// <summary>Uses <paramref name="wallet"/> as the open backend (for the checks).</summary>
    internal void UseBackendForCheck(MoneroWalletService wallet) => _wallet = wallet;

    /// <summary>Stands in for a start in progress (for the checks, which have no backend to start).</summary>
    internal void ShowStartingForCheck(Task starting) => _starting = starting;

    /// <summary>Gets or sets what reads the files kept at the last lock instead of the profile (for the
    /// checks).</summary>
    internal Func<Task<WalletFiles?>>? KeptFilesForCheck { get; set; }

    /// <summary>Creates a wallet screen without a backend inside the given preview profile, for UI
    /// snapshots and tests only.</summary>
    internal static WalletViewModel ForPreview(ProfileViewModel profile, WalletCredentials secrets) => new(profile, secrets, startBackend: false);

    /// <summary>Creates a wallet screen without a backend, alone in a preview profile, for UI snapshots and
    /// tests.</summary>
    internal static WalletViewModel ForPreview(WalletCredentials secrets) =>
        ProfileViewModel.ForPreview(WalletProfile.OfOne(secrets)).Start();

    /// <summary>Gets the vault profile this wallet belongs to (switcher, contacts, lock
    /// countdown).</summary>
    public ProfileViewModel Profile => _profile;

    public string WalletId => _secrets.Id;

    public string WalletName => _secrets.Name;

    /// <summary>Gets whether the wallet is watch-only: it sees incoming payments but cannot
    /// spend.</summary>
    public bool IsViewOnly => _secrets.Kind == WalletKind.ViewOnly;

    public bool CanSpend => _secrets.CanSpend;

    internal void OnRenamed()
    {
        OnPropertyChanged(nameof(WalletName));
        RenameText = _secrets.Name;
    }

    /// <summary>Called when the wallet comes on screen: refresh now, then at the normal
    /// pace.</summary>
    internal void OnForeground()
    {
        _foreground = true;
        RequestRefreshSoon();
    }

    /// <summary>Requests a refresh at the next loop turn, whatever refresh is in progress (that one writes nothing once
    /// this is requested).</summary>
    internal void RequestRefreshSoon()
    {
        _nextRefresh = Clock();
        Interlocked.Increment(ref _refreshRequest);
    }

    /// <summary>Makes the next loop turn refresh (for the checks).</summary>
    internal bool RefreshDueForCheck => SteadyClock.IsDue(_nextRefresh, Clock());

    /// <summary>Gets or sets what a loop turn runs instead of a refresh (for the checks, since a screen without a
    /// backend has none).</summary>
    internal Func<Task>? RefreshForCheck { get; set; }

    /// <summary>Gets or sets what the Refresh button in the header runs instead of the backend scan
    /// (for the checks).</summary>
    internal Func<CancellationToken, Task>? RefreshScanForCheck { get; set; }

    /// <summary>Called when another wallet comes on screen: syncing continues at a slow
    /// pace.</summary>
    internal void OnBackground()
    {
        _foreground = false;
        ShowManage = false;
    }

    // ------------------------------------------------------------------ status, balance and sync

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RefreshTip))]
    private string _status = "The wallet is starting…";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRefresh))]
    private bool _isReady;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRefresh))]
    [NotifyPropertyChangedFor(nameof(RefreshName))]
    [NotifyPropertyChangedFor(nameof(RefreshTip))]
    private bool _startupFailed;

    /// <summary>Gets whether the Refresh button in the header (and Ctrl+R) works. It refreshes a ready wallet and
    /// restarts one whose backend failed, so Retry remains available after the failure callout is closed.</summary>
    public bool CanRefresh => IsReady || (StartupFailed && _secure is null);

    public string RefreshName => StartupFailed ? "Retry" : "Refresh now";

    public string RefreshTip => StartupFailed ? Status : $"Refresh now ({Shortcuts.Command}+R)";

    public static string LockTip => $"Lock all wallets and shred temporary files ({Shortcuts.Command}+L)";

    public static string HideAmountsTip => $"Show or hide amounts ({Shortcuts.Command}+H)";

    /// <summary>Reports a backend failure where it stays visible (the sync line) and in the closable callout.</summary>
    internal void ShowStartupFailure(string status)
    {
        StartupFailed = true;
        Status = status;
        SyncText = status;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LockedBalance))]
    [NotifyPropertyChangedFor(nameof(HasLocked))]
    [NotifyPropertyChangedFor(nameof(BalanceDisplay))]
    [NotifyPropertyChangedFor(nameof(BalanceWhole))]
    [NotifyPropertyChangedFor(nameof(BalanceFraction))]
    [NotifyPropertyChangedFor(nameof(BalanceFractionHead))]
    [NotifyPropertyChangedFor(nameof(BalanceFractionTail))]
    [NotifyPropertyChangedFor(nameof(UnlockedDisplay))]
    [NotifyPropertyChangedFor(nameof(LockedDisplay))]
    private decimal _balance;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(LockedBalance))]
    [NotifyPropertyChangedFor(nameof(HasLocked))]
    [NotifyPropertyChangedFor(nameof(BalanceDisplay))]
    [NotifyPropertyChangedFor(nameof(UnlockedDisplay))]
    [NotifyPropertyChangedFor(nameof(LockedDisplay))]
    private decimal _unlockedBalance;

    /// <summary>Gets the balance still maturing (total minus spendable), never negative.</summary>
    public decimal LockedBalance => Math.Max(0m, Balance - UnlockedBalance);

    public bool HasLocked => LockedBalance > 0m;

    [ObservableProperty] private ulong _height;

    partial void OnHeightChanged(ulong value)
    {
        // The confirmations change in the rows on screen. Rebuilding the lists on every height change
        // would reset their scroll position every few seconds while syncing. A wallet that scans again
        // from its restore height has not reached the rows above it yet, which keep what they say.
        foreach (HistoryRow row in History)
        {
            if (row.Entry.Height <= value)
            {
                row.SetHeight(value);
            }
        }

        UpdateCoinTexts();
    }

    // Node sync tracker
    [ObservableProperty] private double _syncProgress;          // 0 to 100
    [ObservableProperty] private ulong _daemonHeight;
    [ObservableProperty] private bool _isSynced;
    [ObservableProperty] private string _syncText = "Reaching the node…";

    /// <summary>Gets or sets whether balances are masked on screen; stored in the
    /// settings.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(BalanceDisplay))]
    [NotifyPropertyChangedFor(nameof(BalanceWhole))]
    [NotifyPropertyChangedFor(nameof(BalanceFraction))]
    [NotifyPropertyChangedFor(nameof(BalanceFractionHead))]
    [NotifyPropertyChangedFor(nameof(BalanceFractionTail))]
    [NotifyPropertyChangedFor(nameof(UnlockedDisplay))]
    [NotifyPropertyChangedFor(nameof(LockedDisplay))]
    private bool _hideBalances = AppServices.Instance.Settings.HideBalances;

    partial void OnHideBalancesChanged(bool value)
    {
        OnPropertyChanged(nameof(ShowFiatText));
        RebuildHistoryRows(); // history amounts are masked too
        RebuildCoinRows(); // as are coin amounts
        OnPropertyChanged(nameof(FrozenDisplay));
        ShowUnseenNotice();
        foreach (AccountChoice account in Accounts)
        {
            account.Mask(value); // and the balances in the account picker
        }
    }

    private const string Masked = "●●●●●";

    public string BalanceDisplay => HideBalances ? Masked : XmrAmount.Format(Balance);

    /// <summary>Gets the balance split for display: the whole part bright and the fraction dimmed ("12"
    /// and ".4830…").</summary>
    public string BalanceWhole => HideBalances ? Masked : decimal.Truncate(Balance).ToString(CultureInfo.InvariantCulture);

    public string BalanceFraction
    {
        get
        {
            if (HideBalances)
            {
                return string.Empty;
            }

            string full = XmrAmount.Format(Balance);
            int dot = full.IndexOf('.');
            return dot < 0 ? string.Empty : full[dot..];
        }
    }

    /// <summary>Gets the fraction of the balance in two parts: the point and the first four decimals bright and the
    /// rest dimmed, so the figure reads at a glance while every digit remains visible.</summary>
    internal const int BrightDecimals = 4;

    public string BalanceFractionHead => BalanceFraction is { Length: > BrightDecimals + 1 } f ? f[..(BrightDecimals + 1)] : BalanceFraction;

    public string BalanceFractionTail => BalanceFraction is { Length: > BrightDecimals + 1 } f ? f[(BrightDecimals + 1)..] : string.Empty;

    /// <summary>Gets the label for the balance. A watch-only wallet cannot tell which outputs were
    /// spent (that needs the spend key), so it shows what was received instead of calling it a
    /// balance. Once the key image of every coin is imported, what was spent is subtracted.</summary>
    public string BalanceLabel => IsOffline ? "BALANCE · NOT UPDATED"
        : !IsViewOnly ? "BALANCE"
        : _outputs.Count > 0 && _outputs.All(OfflineSigning.HasKeyImage) ? "BALANCE · AS OF THE LAST KEY IMAGES"
        : "RECEIVED · SPENDING NOT VISIBLE";

    /// <summary>Gets whether the label changes what the amount means, so a low window keeps it.</summary>
    public bool BalanceIsQualified => IsOffline || IsViewOnly;

    private string SpendableWord => IsViewOnly ? "Unlocked" : "Spendable";

    public string UnlockedDisplay => HideBalances ? $"{SpendableWord} {Masked}" : $"{SpendableWord} {XmrAmount.Format(UnlockedBalance)} XMR";

    public string LockedDisplay => HideBalances ? $"Maturing {Masked}" : $"Maturing {XmrAmount.Format(LockedBalance)} XMR";

    /// <summary>Hides or shows amounts in every open wallet, not only this one, so switching to
    /// another wallet never puts its balance on screen.</summary>
    [RelayCommand]
    private void ToggleBalances() => _profile.SetHideBalances(!HideBalances);

    /// <summary>Gets the Monero network of this wallet, shown as a badge so a mainnet wallet with
    /// real money is never mistaken for a test wallet or the reverse. A local regtest node uses
    /// mainnet-format addresses but holds no real money, so it gets a label of its own.</summary>
    public string NetworkLabel => IsLocalTestChain ? "Regtest · test chain on this computer" : _secrets.Network.ToString();

    public bool IsMainnetWallet => _secrets.Network == MoneroNetwork.Mainnet && !IsLocalTestChain;

    /// <summary>Gets the network as the Browser link is told it: Mainnet, Stagenet, Testnet or
    /// Regtest.</summary>
    internal string CompanionNetwork => IsLocalTestChain ? "Regtest" : _secrets.Network.ToString();

    /// <summary>Gets whether the node is the user's own private test chain (see
    /// MoneroDiagnostics.IsLocalTestChainAsync).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NetworkLabel))]
    [NotifyPropertyChangedFor(nameof(IsMainnetWallet))]
    private bool _isLocalTestChain;

    /// <summary>Gets or sets the visible tab: 0 Receive, 1 Send, 2 History, 3 Contacts, 4 Tools, 5
    /// Coins.</summary>
    [ObservableProperty] private int _selectedTab;

    /// <summary>The number of tabs (shortcuts Ctrl+1 to Ctrl+6).</summary>
    internal const int TabCount = 6;

    /// <summary>Moves to a tab (0-based) for Ctrl+1 to Ctrl+6; called by the key handler of the
    /// view.</summary>
    internal void GoToTab(int index)
    {
        if (IsReady && index is >= 0 and < TabCount)
        {
            SelectedTab = index;
        }
    }

    // ------------------------------------------------------------------ network route

    /// <summary>Gets the SOCKS proxy the backend of this wallet was started with (null means
    /// direct). It is fixed for the life of the backend, and the app probes take the same route,
    /// never another.</summary>
    private string? _route;

    /// <summary>Gets how this wallet reaches its node: "Tor", "SOCKS proxy", "Direct" or "Local
    /// node".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RouteText))]
    [NotifyPropertyChangedFor(nameof(RouteIsTor))]
    [NotifyPropertyChangedFor(nameof(RouteIsPrivate))]
    [NotifyPropertyChangedFor(nameof(RouteIsPublic))]
    [NotifyPropertyChangedFor(nameof(RouteDown))]
    [NotifyPropertyChangedFor(nameof(RouteTip))]
    private string _routeName = string.Empty;

    public bool RouteIsTor => RouteName == "Tor";

    /// <summary>Gets whether the backend was started with a built-in Tor port as its proxy (it sends there
    /// for its whole life, whether or not tor holds the port).</summary>
    internal bool SendsThroughTor => RouteIsTor && _route is not null;

    /// <summary>Gets whether the route is direct, a node on this computer or none at all, shown as a plain
    /// badge.</summary>
    public bool RouteIsPublic => RouteName is "Direct" or "Local node" or "Offline";

    /// <summary>Gets or sets whether the absent built-in Tor counts as connected (UI
    /// previews).</summary>
    private bool? _torUpForPreview;

    /// <summary>Sets a route for a wallet screen without a backend (UI snapshots and tests only); <paramref
    /// name="proxy"/> stands in for the SOCKS address a backend would have been started with.</summary>
    internal void ShowRouteForPreview(string routeName, bool torUp = true, string? proxy = null)
    {
        _torUpForPreview = torUp;
        _route = proxy;
        RouteName = routeName;
    }

    /// <summary>Gets whether the node cannot see the IP address of this computer (Tor or the user's
    /// proxy).</summary>
    public bool RouteIsPrivate => IsProxiedRoute(RouteName);

    /// <summary>Returns whether a route name (see <c>AppServices.DescribeRoute</c>) goes through a SOCKS
    /// proxy.</summary>
    internal static bool IsProxiedRoute(string routeName) => routeName is "Tor" or "SOCKS proxy";

    /// <summary>Returns whether switching a running wallet to a node reached by <paramref
    /// name="routeForNewNode"/> requires a backend restart. monero-wallet-rpc keeps its route to nodes
    /// (set_daemon can neither add nor remove --proxy), and so does the app node check. A wallet opened on a
    /// node on this computer has no proxy (Tor cannot reach it), so a remote node switched in live would be
    /// contacted directly while Tor is on, and a wallet opened behind the proxy could no longer reach a node on
    /// this computer.</summary>
    internal static bool NodeSwitchNeedsRestart(bool backendBehindProxy, string routeForNewNode) =>
        backendBehindProxy != IsProxiedRoute(routeForNewNode);

    /// <summary>Performs the full route change check: besides direct versus proxied, moving between Tor and a
    /// custom SOCKS proxy, or changing the configured proxy address, also requires a backend
    /// restart.</summary>
    internal static bool NodeSwitchNeedsRestart(
        string currentRouteName,
        string? currentProxy,
        string routeForNewNode,
        string? targetSocksProxy)
    {
        if ((currentProxy is not null) != IsProxiedRoute(routeForNewNode))
        {
            return true;
        }

        if (!IsProxiedRoute(routeForNewNode))
        {
            return false;
        }

        if (currentRouteName != routeForNewNode)
        {
            return true;
        }

        // Tor to Tor keeps the existing circuit-isolated port of the wallet; SOCKS proxy to SOCKS
        // proxy restarts when the configured address changed.
        return routeForNewNode == "SOCKS proxy"
               && !string.Equals(currentProxy, targetSocksProxy, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Gets whether the route is the built-in Tor while it is not connected, so node traffic is held
    /// back.</summary>
    public bool RouteDown => RouteIsTor && !(_torUpForPreview ?? AppServices.Instance.Tor.IsReady);

    public string RouteText => RouteName switch
    {
        "" => string.Empty,
        "Tor" => RouteDown ? "Tor reconnecting" : "Tor",
        "SOCKS proxy" => "Proxy",
        "Offline" => "No connection",
        _ => "Direct",
    };

    public string RouteTip => RouteName switch
    {
        "Tor" => RouteDown
            ? "Waiting for Tor to reconnect. Node requests are paused."
            : "Tor hides your IP address from the node.",
        "SOCKS proxy" => "Connected through your SOCKS proxy.",
        "Local node" => "Connected to a node on this computer.",
        "Offline" => "This wallet uses no node. Its balance and history do not update.",
        _ => "The node can see your IP address. Enable Tor in Settings to hide it.",
    };

    /// <summary>Shows the progress of the built-in Tor on the sync line while the backend waits for
    /// it.</summary>
    private bool _waitingForTor;

    private void OnTorChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (_waitingForTor && e.PropertyName == nameof(TorController.StatusText))
        {
            SyncText = AppServices.Instance.Tor.StatusText;
        }

        if (e.PropertyName == nameof(TorController.State))
        {
            OnPropertyChanged(nameof(RouteDown));
            OnPropertyChanged(nameof(RouteText));
            OnPropertyChanged(nameof(RouteTip));
        }
    }

    // ------------------------------------------------------------------ accounts

    public ObservableCollection<AccountChoice> Accounts { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AccountIndex))]
    private AccountChoice? _selectedAccount;

    /// <summary>Gets or sets the account that the balance, Receive, Send and History work
    /// with.</summary>
    public uint AccountIndex => SelectedAccount?.Index ?? 0;

    public bool HasSeveralAccounts => Accounts.Count > 1;

    partial void OnSelectedAccountChanged(AccountChoice? value)
    {
        if (value is null)
        {
            return;
        }

        // Everything shown is per account, so start over from the new one, the balance included; otherwise
        // the figures of the previous account would stay next to its empty history until the new ones are
        // read.
        Balance = 0m;
        UnlockedBalance = 0m;
        _entries = Array.Empty<TransferEntry>();
        History.Clear();
        _outputs = Array.Empty<OwnedOutput>();
        Coins.Clear();
        RebuildCoinRows(); // the rows behind the filter and sort belonged to the previous account as well
        HasCoins = false;
        FrozenAtomic = 0; // what the coins of the previous account held; its Frozen pill goes with them
        CoinsSummary = string.Empty;
        HasHistory = false;
        Addresses.Clear();
        ReceiveAddress = string.Empty;
        ReceiveNotice = string.Empty;
        ForgetReserveProof();
        OnPropertyChanged(nameof(SendAddressLookalike)); // knowledge of the other accounts stays (_knownByAccount)
        RequestRefreshSoon();
        _ = SoftRefreshAsync();
    }

    private string AccountLabel(uint index) => _secrets.AccountLabels.GetValueOrDefault(index) ?? string.Empty;

    /// <summary>Brings the account list in line with the wallet (accounts appear as payments to them
    /// are found) and shows the balance of each one.</summary>
    private async Task RefreshAccountsAsync(CancellationToken ct)
    {
        GetAccountsResult accounts = await _wallet.GetAccountsAsync(ct);
        foreach (AccountInfo a in accounts.Accounts.OrderBy(a => a.AccountIndex))
        {
            AccountChoice? choice = Accounts.FirstOrDefault(c => c.Index == a.AccountIndex);
            if (choice is null)
            {
                choice = new AccountChoice(a.AccountIndex, AccountLabel(a.AccountIndex));
                Accounts.Add(choice);
                OnPropertyChanged(nameof(HasSeveralAccounts));
            }

            choice.SetBalance(a.Balance, HideBalances);
        }
    }

    // ------------------------------------------------------------------ lifecycle

    /// <summary>Raised when the user asks for Settings from this screen (for example from the startup failure
    /// banner).</summary>
    [RelayCommand]
    private void OpenSettings() => _profile.RequestSettings();

    private async Task InitializeAsync()
    {
        if (_disposed)
        {
            // Locked before a restart got here, so start nothing. The files it would have resumed from stay for
            // the lock, which keeps them like those of a running backend and drops them afterwards.
            return;
        }

        CancellationToken ct = _cts.Token; // read once, because the source is disposed after the lock while the token stays usable
        StartupFailed = false;
        IsReady = false;
        DropReviewOfOldBackend();
        ForgetUnseenPayments();
        if (IsSynced)
        {
            (IsSynced, SyncProgress, SyncText) = (false, 0, "Reaching the node…"); // that was the backend before this one
        }

        OnBackendStarting();
        _tipAsked = null; // a reopened wallet (on another node, for example) asks for the tip at once
        try
        {
            // The route is decided first (waiting for the built-in Tor when it is on) and the
            // backend starts with it, so nothing reaches the node another way in the meantime.
            bool offline;
            RouteName = AppServices.Instance.DescribeRoute(_secrets.DaemonAddress);
            if (RouteIsTor && !AppServices.Instance.Tor.IsReady)
            {
                Status = "Tor is connecting…";
                SyncText = AppServices.Instance.Tor.StatusText;
                _waitingForTor = true;
            }

            try
            {
                // Read once, so a change in Settings meanwhile never starts a backend with a node and without its route.
                offline = AppServices.Instance.Settings.StayOffline;
                _route = offline ? null : await AppServices.Instance.GetWalletProxyAsync(_secrets.DaemonAddress, ct);
            }
            finally
            {
                _waitingForTor = false;
            }
            ct.ThrowIfCancellationRequested();
            try { await _wallet.DisposeAsync(); } catch { /* the placeholder never opened */ }
            ct.ThrowIfCancellationRequested();
            _wallet = AppServices.Instance.CreateWalletService(_route, offline);
            RouteName = _wallet.IsOffline ? "Offline" : RouteName;
            RaiseOffline();

            // Reading the kept files cannot be canceled, so a lock that arrives in the meantime is noticed once
            // they are read.
            WalletFiles? resume = _resume ?? await (KeptFilesForCheck?.Invoke() ?? ResumeFilesAsync());
            _resume = _secure is null ? resume : null;
            bool isOpen = false;
            try
            {
                ct.ThrowIfCancellationRequested();
                Status = resume is not null ? "Opening the wallet where its scan ended…"
                    : _secrets.Kind == WalletKind.Seed ? "Restoring the wallet from its seed…" : "Restoring the wallet from its keys…";
                if (_secrets.TrustFor(_secrets.DaemonAddress).Kind == NodeTrustKind.ReadFirst)
                {
                    SyncText = "Reading the certificate of the node…"; // the backend starts pinned to what it shows
                }

                await OpenBackendAsync(resume, ct);
                isOpen = true;
            }
            finally
            {
                if (isOpen || _secure is not null)
                {
                    _resume = null;
                    resume?.Dispose();
                }
            }

            _scanFrom = _wallet.Resumed ? await _wallet.GetHeightAsync(ct) : 0;
            IsLocalTestChain = _wallet.IsLocalTestChain;
            _profile.NoteLocalTestChain(WalletId, IsLocalTestChain);
            if (!AcceptOpenedAddress(await _wallet.GetPrimaryAddressAsync(ct)))
            {
                // The backend holds another wallet than the one recorded, so it does not keep scanning it.
                try { await _wallet.DisposeAsync(); } catch { /* best effort, the failure is already shown */ }
                return;
            }

            OnBackendStarted(_wallet.SessionCertificate);
            IsReady = true;
            Status = "Syncing in the background…";
            _nodeTurn = Clock();

            // The loops start without Task.Run so their awaits resume on the UI thread, because they change bound
            // collections and properties, which must happen there. The first refresh is not awaited: a node that does not
            // answer can hold it up for minutes, and until this start is over no other node can be chosen.
            _nodeWatchLoop ??= WatchNodeLoopAsync(ct);
            if (_autoRefreshLoop is null)
            {
                _autoRefreshLoop = AutoRefreshLoopAsync(ct);
            }
            else
            {
                RequestRefreshSoon();
            }
        }
        catch (OperationCanceledException)
        {
            // Locked or closed during startup, so there is nothing to do.
        }
        catch (Exception ex) when (_secure is not null)
        {
            // Not logged, because the log must not reveal that a secure wallet was opened. It cannot be retried without
            // its passphrase.
            ShowStartupFailure("The secure wallet could not be opened: "
                               + (ex is NodeCertificateUnreadableException ? NodeCertificateUnreadableException.Reason : Friendly(ex)) + " " + SecureRetryText);
        }
        catch (Exception ex)
        {
            Log.ErrorOnce("wallet-startup", "Wallet did not start", ex); // once per run, never a count per wallet
            ShowStartupFailure("The wallet could not start. " + Friendly(ex));
        }
    }

    /// <summary>The startup failure shown when a seed wallet opens to another main address than the one recorded
    /// for it.</summary>
    internal const string OtherAddressText =
        "This wallet now opens to a different address than the one recorded for it. Do not receive or send. Check monero-wallet-rpc in Settings.";

    /// <summary>
    /// Takes the main address the backend reported after opening. A seed wallet whose address is recorded must open
    /// to that address: the same seed and offset restored to another wallet (a monero-wallet-rpc that decodes the
    /// seed or passphrase differently, or a wrong one) would otherwise show an empty wallet and a new receive address.
    /// Then nothing is published and the failure is shown instead. A wallet with no address recorded yet records it.
    /// The first start shows the main address on Receive. A restart leaves the address shown there as it is, because it
    /// belongs to the selected account and the user may have chosen it.
    /// Returns whether the wallet may go on.
    /// </summary>
    internal bool AcceptOpenedAddress(string opened)
    {
        string recorded = _secrets.Address.Trim();
        if (_secrets.Kind == WalletKind.Seed && recorded.Length > 0 && !string.Equals(opened, recorded, StringComparison.Ordinal))
        {
            IsReady = false;
            ShowStartupFailure(OtherAddressText);
            return false;
        }

        if (PrimaryAddress != opened)
        {
            ReceiveAddress = string.Empty; // an address shown before this start is not one of the wallet that opened
            Addresses.Clear(); // nor are those in the list
        }

        PrimaryAddress = opened;
        _ = _profile.NoteAddressAsync(WalletId, PrimaryAddress);
        if (AccountIndex == 0 && ReceiveAddress.Length == 0)
        {
            ReceiveAddress = PrimaryAddress; // another account gets its own when its addresses are read
        }

        return true;
    }

    /// <summary>Gets whether a restart is in progress. Retry in the callout and Refresh in the header are
    /// separate commands, and StartupFailed stays set until the restart begins, so the second one must not
    /// start another.</summary>
    private bool _retrying;

    [RelayCommand]
    private async Task RetryStartupAsync()
    {
        if (_secure is not null)
        {
            ShowStartupFailure(SecureRetryText); // its passphrase is not held, so no backend can start for it again
            return;
        }

        if (_retrying || _cts.IsCancellationRequested)
        {
            return;
        }

        _retrying = true;
        try
        {
            // InitializeAsync rebuilds the wallet service, so a monero-wallet-rpc path, node or route
            // just changed in Settings takes effect (the service captures them when constructed).
            try { await _wallet.DisposeAsync(); } catch { /* best effort */ }

            await (_starting = InitializeAsync());
        }
        finally
        {
            _retrying = false;
        }
    }

    private async Task AutoRefreshLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await RefreshTickAsync();
                FiatTick(ct);
                await Task.Delay(1000, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // expected at lock or dispose
        }
        catch (Exception ex)
        {
            Log.WarnOnce("refresh-loop", "Automatic refresh stopped: " + ex.GetType().Name);
        }
    }

    /// <summary>Runs one turn of the refresh loop: refreshes when due, then schedules the next one.</summary>
    internal async Task RefreshTickAsync()
    {
        if (!SteadyClock.IsDue(_nextRefresh, Clock()))
        {
            return;
        }

        int seen = Volatile.Read(ref _refreshRequest);
        Volatile.Write(ref _gateSkipped, 0);
        await (RefreshForCheck?.Invoke() ?? SoftRefreshAsync());
        if (FailoverDue)
        {
            await FailOverAsync(); // the node has been silent for a minute, so switch to the next one on the list if it answers
        }

        bool skippedForGate = Interlocked.Exchange(ref _gateSkipped, 0) == 1;

        // Quick while the node catches up, relaxed once synced, slow in the background. The relaxed
        // delays vary by up to a quarter either way, so wallets opened together do not query their
        // nodes in lockstep (which would link them however separate their circuits). A refresh-now
        // request made meanwhile (an account switch) keeps its deadline.
        int delayMs = !_foreground || IsSynced ? Jittered(RefreshEveryMs) : RefreshEveryMs;
        if (skippedForGate)
        {
            // Another refresh (the Refresh button, a send, a freeze) held the gate, so this turn read nothing;
            // an account switched meanwhile must not wait a whole interval for the figures of the new account.
            _nextRefresh = Clock() + SteadyClock.DelayTicks(1000);
        }
        else if (Volatile.Read(ref _refreshRequest) == seen)
        {
            _nextRefresh = Clock() + SteadyClock.DelayTicks(delayMs);
        }
    }

    /// <summary>Gets the pace of the refresh loop, before it varies.</summary>
    private int RefreshEveryMs => !_foreground ? 60_000
        : IsSynced ? Math.Clamp(AppServices.Instance.AutoRefreshSeconds, 5, 600) * 1000
        : 3000;

    /// <summary>Set when a refresh found the gate held by another and read nothing.</summary>
    private int _gateSkipped;

    /// <summary>How often the node tip is requested while catching up (see <see cref="SoftRefreshAsync"/>).</summary>
    internal static readonly TimeSpan TipAskInterval = TimeSpan.FromSeconds(30);

    /// <summary>When the node was last asked for its tip (<see cref="Clock"/>), or null when not
    /// yet.</summary>
    private long? _tipAsked;

    /// <summary>Returns <paramref name="ms"/> varied randomly by up to a quarter.</summary>
    internal static int Jittered(int ms) => ms - (ms / 4) + System.Security.Cryptography.RandomNumberGenerator.GetInt32((ms / 2) + 1);

    /// <summary>Refreshes without blocking by reading the current balance, height and history. Errors are
    /// soft.</summary>
    private async Task SoftRefreshAsync()
    {
        if (!IsReady || _disposed)
        {
            return;
        }

        // Skipped rather than queued while a refresh is already in progress. The gate may be
        // disposed by a concurrent lock or close racing this call.
        try
        {
            if (!await _refreshGate.WaitAsync(0))
            {
                Volatile.Write(ref _gateSkipped, 1); // the loop asks again soon instead of waiting a whole interval
                return;
            }
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        bool readElsewhere = false;
        _refreshSince = Clock();
        try
        {
            uint account = AccountIndex;
            int request = Volatile.Read(ref _refreshRequest);
            (decimal balance, decimal unlocked) = await _wallet.GetBalanceAsync(account, _cts.Token);
            if (account != AccountIndex || request != Volatile.Read(ref _refreshRequest))
            {
                return; // the account changed, or a new refresh was requested, in the meantime; the next refresh shows it
            }

            (Balance, UnlockedBalance) = (balance, unlocked);
            Height = await _wallet.GetHeightAsync(_cts.Token);

            await AskNodeAsync();
            UpdateSyncStatus();
            bool poolRead = !PaymentInFlight && (_poolReadHolds || await HasAllBlocksAsync(_cts.Token));
            if (poolRead)
            {
                await ReadPoolAgainAsync(_cts.Token);
                (balance, unlocked) = await _wallet.GetBalanceAsync(account, _cts.Token);
                if (account != AccountIndex)
                {
                    return;
                }

                (Balance, UnlockedBalance) = (balance, unlocked);
            }

            try
            {
                await RefreshAccountsAsync(_cts.Token);
                await RefreshAddressesAsync(_cts.Token);
                await RefreshCoinsAsync(_cts.Token);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                Log.InfoOnce("address-refresh", "Addresses not refreshed: " + ex.GetType().Name);
            }

            // History is often unavailable until the wallet finishes scanning, so a passing
            // get_transfers failure here must not change the sync status; the last known list is
            // kept.
            try
            {
                List<string>? recorded = RecordedPayments(); // before the history, so one confirmed meanwhile is not missed in it
                IReadOnlyList<TransferEntry> entries = WithOwnPayments(await _wallet.GetHistoryAsync(account, _cts.Token));
                if (recorded is not null && HasCaughtUp)
                {
                    await FindUnseenPaymentsAsync(recorded, entries, _cts.Token);
                }

                // Rebuilt only when something changed, because rebuilding on every refresh would
                // reset the scroll position (and any selection) every 20 seconds.
                entries = WithUnseenPayments(entries);
                if (account == AccountIndex && !SameHistory(_entries, entries))
                {
                    SetHistory(entries);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                Log.InfoOnce("history-not-ready", "History not ready yet: " + ex.GetType().Name);
            }

            if (poolRead)
            {
                UpdateSyncStatus(); // Synced shows only over a History that lists the waiting payments
            }

            // The addresses and payees of every account feed the lookalike warning, not only those of the
            // account on screen.
            if (account == AccountIndex)
            {
                NoteKnownOnScreen();
            }

            readElsewhere = true;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            // Separates a dead backend process from a slow node, because repeated connection errors
            // against a dead wallet-rpc would otherwise read as a sync problem forever. The startup
            // failure banner offers Retry, which rebuilds the whole service.
            if (_endsBackend)
            {
                // The restart in progress ended it, and what it held up with it.
            }
            else if (ex is WalletReopenException && !_wallet.BackendExited)
            {
                IsReady = false; // the backend holds no wallet now
                ShowStartupFailure("The wallet backend closed the wallet and did not open it again. " + (_secure is not null ? SecureRetryText : "Press Retry to start it again."));
            }
            else if (_wallet.BackendExited && _secure is not null)
            {
                IsReady = false; // not logged and not restarted, because its passphrase is not held
                ShowStartupFailure("The backend of the secure wallet stopped. " + SecureRetryText);
            }
            else if (_wallet.BackendExited)
            {
                Log.ErrorOnce("backend-exited", "The wallet backend exited on its own.");
                IsReady = false;
                ShowStartupFailure("The wallet backend stopped on its own. Press Retry to start it again.");
            }
            else
            {
                SyncText = "Sync problem: " + Friendly(ex);
            }
        }
        finally
        {
            _refreshSince = null;

            // The gate may be disposed by a concurrent lock or close racing a manual refresh.
            try { _refreshGate.Release(); } catch (ObjectDisposedException) { }
        }

        if (readElsewhere)
        {
            // Outside the gate and not awaited, so a payment under review and the next refresh never wait for
            // the addresses and history of another account (a large or Tor-routed wallet takes a while to read
            // them).
            _ = ReadKnownElsewhereAsync();
        }
    }

    /// <summary>Gets whether the wallet has scanned up to the node, and only the transactions that wait in the node are left
    /// to read again (see <see cref="MoneroWalletService.PoolReadDue"/>). It does not show Synced before that.</summary>
    private bool _poolReadHolds;

    /// <summary>How many blocks a node may name beyond those it hands out for the wallet to count as scanned. A coin can be
    /// spent only ten blocks after its own, so a wallet that lacks fewer knows every coin a waiting payment can spend.</summary>
    internal const ulong BlocksWithoutCoins = 10;

    /// <summary>Returns whether a wallet a few blocks short of the height its node names has all the blocks that node hands
    /// out (several nodes can answer at one address, one a little behind the other). The backend asks for them itself, so a
    /// node that does not answer is never taken for one that has no more. Without this, such a wallet would wait for the second
    /// read, and a payment for the wallet, without end.</summary>
    private async Task<bool> HasAllBlocksAsync(CancellationToken ct)
    {
        if (!PoolReadIsDue || DaemonHeight == 0 || _node.StillSyncing || Height + BlocksWithoutCoins <= DaemonHeight)
        {
            return false;
        }

        ulong before = Height;
        await _wallet.RefreshAsync(ct);
        Height = await _wallet.GetHeightAsync(ct);
        return Height == before;
    }

    /// <summary>Shown while the waiting transactions are read again.</summary>
    internal const string ReadingPoolText = "Syncing · looking for payments that wait for a block";

    /// <summary>Reads the waiting transactions again, once per start, now that every coin is known. A wallet that resumed
    /// from kept files knew its coins and its payments when the scan began, so it is asked for that only when something
    /// says it missed one: a waiting arrival, which can be the change of a payment, or a recorded payment no account
    /// lists. A secure wallet has no record of the payments of an earlier opening, so it always reads them.</summary>
    private async Task ReadPoolAgainAsync(CancellationToken ct)
    {
        if (_wallet.Resumed && _secure is null)
        {
            IReadOnlyList<TransferEntry> all = await _wallet.GetWholeHistoryAsync(ct);
            HashSet<string> sent = all.Where(IsSentRow).Select(e => e.TxId).ToHashSet(StringComparer.Ordinal);
            if (!all.Any(e => e.Type == "pool") && _secrets.Payments.Keys.All(sent.Contains))
            {
                _wallet.SkipPoolRead();
                return;
            }
        }

        await _wallet.ReadPoolAgainAsync(ct);
    }

    /// <summary>Tracks node sync by comparing the height the wallet has scanned with the node tip. While the
    /// wallet catches up (a refresh every 3 s) the tip is requested at most every 30 s, because it moves once
    /// every two minutes and over Tor each request is a new connection on the wallet circuit. Through the
    /// built-in Tor while it is not connected the app requests nothing, as the backend sends nothing. Whether
    /// the node answered is recorded for the switch to a backup node (<see cref="FailOverAsync"/>).</summary>
    internal Task AskNodeAsync() => _asking.IsCompleted ? _asking = AskNodeCoreAsync() : _asking;

    /// <summary>The question to the node under way, which the refresh and the watch share (see <see
    /// cref="WatchNodeAsync"/>).</summary>
    private Task _asking = Task.CompletedTask;

    private async Task AskNodeCoreAsync()
    {
        _nodeTurn = Clock();
        if (IsOffline)
        {
            StoreDaemonProbe(default);
            NoteNodeNotAsked(); // there is no node, so none is silent
        }
        else if (RouteDown)
        {
            StoreDaemonProbe(default);
            NoteNodeNotAsked(); // the route is down, not the node
        }
        else if (DaemonHeight == 0 || IsSynced || _tipAsked is not { } asked || SteadyClock.Elapsed(asked, Clock()) >= TipAskInterval)
        {
            _tipAsked = Clock();
            if (ProbeNodeForCheck is null && _route is null && IsProxiedRoute(AppServices.Instance.DescribeRoute(_secrets.DaemonAddress)))
            {
                // The backend was started without a proxy, but the wallet's node now needs one (it was changed while
                // the wallet started), so a check would go out directly. Nothing is sent until the wallet restarts.
                StoreDaemonProbe(default);
                NoteNodeNotAsked();
                return;
            }

            string node = _secrets.DaemonAddress;
            try
            {
                StoreDaemonProbe(await (ProbeNodeForCheck?.Invoke(node, _cts.Token)
                                        ?? MoneroDiagnostics.ProbeDaemonInfoAsync(node, _route, CheckTrustFor(node), _cts.Token)));
                NoteNodeAnswered();
                if (_certificateChange is not null)
                {
                    ForgetCertificateChange(node); // it shows its pinned certificate again
                    RaiseCertificateLine();
                }
            }
            catch (NodeCertificateChangedException ex)
            {
                // The pinned node, or the node not pinned yet whose certificate was read at the start, shows another
                // certificate. wallet-rpc refuses it as well, so it counts as silent and a minute of these moves the
                // wallet to a backup node; nothing is pinned again by itself.
                StoreDaemonProbe(default);
                if (!_cts.IsCancellationRequested && _secrets.DaemonAddress == node)
                {
                    OnNodeCertificateChanged(ex.Fingerprint);
                    NoteNodeFailed();
                }
            }
            catch (Exception ex) when (MoneroDiagnostics.IsUnverifiedTls(ex))
            {
                // The node answered with a certificate this check refuses but the backend accepts, so it is not
                // silent: no failover is counted, and the sync line shows no node height.
                StoreDaemonProbe(default);
                NoteNodeNotAsked();
            }
            catch
            {
                StoreDaemonProbe(default); // the node is briefly unreachable, so keep the last balances
                if (!_cts.IsCancellationRequested)
                {
                    NoteNodeFailed(); // a minute of these switches the wallet to a backup node
                }
            }
        }
    }

    /// <summary>Gets or sets whether the waiting transactions are still to be read again, in place of the backend (for the
    /// checks).</summary>
    internal bool? PoolReadDueForCheck { get; set; }

    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>What the node last reported about the network height and whether it has caught up
    /// (see <see cref="DaemonProbe"/>); its own height is <see cref="DaemonHeight"/>.</summary>
    private DaemonProbe _node;

    private void StoreDaemonProbe(DaemonProbe probe)
    {
        _node = probe;
        DaemonHeight = probe.Height;
    }

    private bool PoolReadIsDue => PoolReadDueForCheck ?? _wallet.PoolReadDue;

    /// <summary>Gets whether Review, Send max and Send now wait for the scan and for the second read of the waiting
    /// transactions that ends it, whatever the height. Until then the balance counts coins that a later block or a waiting
    /// payment spends. A payment from them can go out twice, and one that the node refuses shows it a second ring of a coin
    /// spent long ago, whose real place both rings share. A node that does not answer never ends the wait.</summary>
    private bool HoldsForScan => PoolReadIsDue && !IsOffline;

    /// <summary>Gets whether the wallet has scanned up to the node and read its waiting transactions, so that what History
    /// does not list is not known there. It holds a moment before the screen says Synced.</summary>
    private bool HasCaughtUp => !IsOffline && DaemonHeight > 0 && !_node.StillSyncing && Height + 1 >= DaemonHeight && !PoolReadIsDue;

    /// <summary>Applies the node report and shows the resulting sync state. Internal so a check can drive
    /// it.</summary>
    internal void ApplyDaemonProbe(DaemonProbe probe)
    {
        StoreDaemonProbe(probe);
        UpdateSyncStatus();
    }

    private void UpdateSyncStatus()
    {
        ulong wallet = Height;
        ulong node = DaemonHeight;
        _poolReadHolds = false;

        if (IsOffline)
        {
            IsSynced = false;
            SyncProgress = 0;
            SyncText = "No connection · this wallet uses no node";
            Status = SyncText;
            UpdateKeepSyncHint();
            return;
        }

        if (node == 0)
        {
            IsSynced = false;
            SyncProgress = 0;
            SyncText = !NodeCertificateChanged ? "Reaching the node…"
                : IsSecureWallet ? "The certificate of this node changed." : "The certificate of this node changed. Check it in Manage.";
            Status = SyncText;
            UpdateKeepSyncHint();
            return;
        }

        if (_node.StillSyncing)
        {
            // The node is still downloading the chain, so whatever the wallet has scanned, the node height is
            // not the network tip and a balance read from it can be short.
            IsSynced = false;
            ulong from = Math.Min(Math.Max(_secrets.RestoreHeight, _scanFrom), node);
            double scanned = wallet > from ? Math.Min(wallet, node) - from : 0;
            SyncProgress = Math.Clamp(100.0 * scanned / Math.Max(1, node - from), 0, 99.9);
            SyncText = _node.TargetHeight > 0
                ? $"The node is still syncing ({node.ToString("N0", Inv)} of {_node.TargetHeight.ToString("N0", Inv)})"
                : $"The node is still syncing ({node.ToString("N0", Inv)})";
            Status = SyncText;
            UpdateKeepSyncHint();
            return;
        }

        if (wallet + 1 >= node && PoolReadIsDue)
        {
            _poolReadHolds = true;
            IsSynced = false;
            SyncProgress = 99.9;
            SyncText = ReadingPoolText;
        }
        else if (wallet + 1 >= node)
        {
            IsSynced = true;
            SyncProgress = 100;
            SyncText = $"Synced · block {node.ToString("N0", Inv)}";
        }
        else
        {
            IsSynced = false;
            // Progress covers the part of the chain this wallet actually scans (restore height to tip,
            // or from where a kept scan resumed), not the chain from genesis, so a wallet restored near
            // the tip does not show a high percentage while it is still scanning.
            ulong start = Math.Min(Math.Max(_secrets.RestoreHeight, _scanFrom), node);
            double done = wallet > start ? wallet - start : 0;
            SyncProgress = Math.Clamp(100.0 * done / Math.Max(1, node - start), 0, 99.9);
            ulong behind = node - wallet;
            string? eta = EstimateTimeLeft(wallet, behind, start);
            SyncText = wallet < start
                // Below its start, wallet-rpc fetches block hashes only (32 bytes per block, no
                // scanning), so its height races ahead and says nothing about how long the blocks will
                // take.
                ? $"Syncing · getting block hashes up to {start.ToString("N0", Inv)}  ·  {wallet.ToString("N0", Inv)} / {start.ToString("N0", Inv)}"
                : $"Syncing · {SyncProgress.ToString("0.0", Inv)}%  ·  {wallet.ToString("N0", Inv)} / {node.ToString("N0", Inv)}  ({behind.ToString("N0", Inv)} behind)" +
                  (eta is { } left ? $"  ·  {left}" : string.Empty);
        }

        Status = SyncText;
        UpdateKeepSyncHint();
    }

    /// <summary>Gets whether the hint below the sync bar shows: a catch-up from the restore height has run
    /// for half a minute with Remember sync progress off, so it would otherwise have resumed where the last
    /// scan ended. It disappears once synced, when the setting is switched on, or for good through its close
    /// button.</summary>
    [ObservableProperty] private bool _showKeepSyncHint;

    /// <summary>The start of the current catch-up from the restore height, or null while synced or resumed.</summary>
    private DateTime? _catchingUpSince;

    /// <summary>How long a catch-up runs before the hint shows; a quick one (a node on this computer) needs
    /// none.</summary>
    internal static readonly TimeSpan KeepSyncHintDelay = TimeSpan.FromSeconds(30);

    internal void UpdateKeepSyncHint(DateTime? now = null)
    {
        DateTime t = now ?? DateTime.UtcNow;
        bool catchingUp = IsReady && !IsSynced && DaemonHeight > 0 && _scanFrom == 0; // _scanFrom > 0 means a kept scan resumed
        _catchingUpSince = catchingUp ? _catchingUpSince ?? t : null;
        AppSettings settings = AppServices.Instance.Settings;
        ShowKeepSyncHint = catchingUp && _secure is null && !settings.KeepSyncProgress && !settings.HideKeepSyncHint
                           && t - _catchingUpSince >= KeepSyncHintDelay;
    }

    [RelayCommand]
    private void DismissKeepSyncHint()
    {
        ShowKeepSyncHint = false;
        AppServices.Instance.Settings.HideKeepSyncHint = true;
        try
        {
            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Saving settings failed: " + ex.GetType().Name); // hidden for this run regardless
        }
    }

    /// <summary>The period over which scan speed is measured: long enough to smooth the batches of wallet-rpc (its
    /// height moves in jumps), short enough to follow a speed change (bigger blocks, a slower circuit).</summary>
    internal static readonly TimeSpan ScanSpeedWindow = TimeSpan.FromMinutes(2);

    // Samples (time, wallet height) of the block scan within the window, oldest first.
    private readonly Queue<(DateTime At, ulong Height)> _scanSamples = new();

    /// <summary>Returns an estimate such as "roughly 4 min to go" from the scan speed over the last two
    /// minutes, or null until there is half a minute of data. Nothing below <paramref name="scanStart"/>
    /// (the restore height, or where a kept scan ended) is measured, because there wallet-rpc only fetches
    /// block hashes, thousands per second, which would make a ten-minute scan look almost
    /// finished.</summary>
    internal string? EstimateTimeLeft(ulong walletHeight, ulong behind, ulong scanStart, DateTime? now = null)
    {
        DateTime t = now ?? DateTime.UtcNow;
        if (walletHeight <= scanStart || (_scanSamples.Count > 0 && walletHeight < _scanSamples.Last().Height))
        {
            _scanSamples.Clear(); // not scanning blocks yet, or started over (reopened, another node)
            if (walletHeight <= scanStart)
            {
                return null;
            }
        }

        _scanSamples.Enqueue((t, walletHeight));
        while (_scanSamples.Count > 2 && t - _scanSamples.ElementAt(1).At >= ScanSpeedWindow)
        {
            _scanSamples.Dequeue(); // keep one sample at or just past the edge of the window
        }

        (DateTime firstAt, ulong firstHeight) = _scanSamples.Peek();
        double seconds = (t - firstAt).TotalSeconds;
        ulong scanned = walletHeight - firstHeight;
        if (seconds < 30 || scanned == 0)
        {
            return null;
        }

        double left = behind / (scanned / seconds);
        return left switch
        {
            < 60 => "under a minute to go",
            < 3600 => $"roughly {Math.Ceiling(left / 60).ToString(Inv)} min to go",
            < 86400 => $"roughly {(left / 3600).ToString("0.#", Inv)} h to go",
            _ => "over a day to go",
        };
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (StartupFailed)
        {
            await RetryStartupAsync(); // the Retry of the callout, which may have been closed
            return;
        }

        if (!IsReady || Sending)
        {
            return; // a payment being built keeps the scan still (BuildWithFrozenCoinsAsync), because a coin found now could be spent
        }

        // The scan runs under the refresh gate, like the build of a payment, so neither runs during the other. A
        // gate already held (a build, or a refresh in progress) means a refresh follows soon anyway.
        try
        {
            if (!await _refreshGate.WaitAsync(0))
            {
                RequestRefreshSoon();
                return;
            }
        }
        catch (ObjectDisposedException)
        {
            return; // locked in the meantime
        }

        // Forces a synchronous refresh, without letting a slow or hung refresh freeze the UI.
        try
        {
            Status = "Refreshing…";
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            if (!IsOffline) // without a node there is nothing to scan
            {
                await (RefreshScanForCheck?.Invoke(timeout.Token) ?? _wallet.RefreshAsync(timeout.Token));
            }
        }
        catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
        {
            Status = "Refreshing takes longer than usual; syncing continues in the background.";
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex)
        {
            Status = "Refreshing failed: " + Friendly(ex);
        }
        finally
        {
            try { _refreshGate.Release(); } catch (ObjectDisposedException) { }
        }

        await SoftRefreshAsync();
    }

    /// <summary>Locks the whole vault (every wallet), whichever one is shown.</summary>
    [RelayCommand]
    private Task LockAsync() => _profile.LockAsync();

    // ------------------------------------------------------------------ feedback to the view

    /// <summary>Raised for a copy; the view copies (with the timed clipboard clear) and confirms
    /// with a toast.</summary>
    public event Action<string, string>? CopyRequested;

    /// <summary>Raised for a short message at the bottom of the window.</summary>
    public event Action<string, bool>? ToastRequested;

    private void Copy(string? text, string what) => CopyRequested?.Invoke(text ?? string.Empty, what);

    private void Toast(string text, bool ok = true) => ToastRequested?.Invoke(text, ok);

    // ------------------------------------------------------------------ errors

    private static string Friendly(Exception ex) => ex switch
    {
        FileNotFoundException => "monero-wallet-rpc was not found. Set its full path in Settings.",
        TimeoutException => "The wallet backend took too long to answer.",
        MoneroRpcClient.MoneroRpcException rpc => FriendlyRpc(rpc),
        _ => ex.Message,
    };

    /// <summary>Maps raw monero-wallet-rpc errors to readable messages, matched on message text
    /// because the numeric codes are less stable across releases. Unknown errors pass through,
    /// already redacted at the source.</summary>
    private static string FriendlyRpc(MoneroRpcClient.MoneroRpcException rpc)
    {
        string m = rpc.Message;

        if (Has(m, "not enough unlocked money") || Has(m, "not enough money"))
        {
            return "The spendable balance does not cover the amount and the network fee. " +
                   "Wait until incoming funds unlock, or send less.";
        }

        if (Has(m, "wrong address") || Has(m, "invalid address") || Has(m, "invalid destination"))
        {
            return "The wallet backend refused the destination address. Check it again.";
        }

        if (Has(m, "daemon is busy"))
        {
            return "The node is busy (probably still syncing). Try again shortly.";
        }

        if (Has(m, "no connection to daemon") || Has(m, "connection to daemon"))
        {
            return "The connection to the node was lost. Check the node in Manage wallet, Name & node, or try again soon.";
        }

        if (Has(m, "double spend") || Has(m, "tx not possible") || Has(m, "transaction was rejected"))
        {
            return "The prepared transaction is out of date (the wallet changed meanwhile). " +
                   "Review the payment again to rebuild it.";
        }

        if (Has(m, "fee is too low") || Has(m, "fee too low"))
        {
            return "The network refused the fee as too low. Pick a higher priority.";
        }

        if (Has(m, "watch-only") || Has(m, "watch only"))
        {
            return "This wallet is watch-only, so it cannot spend or sign.";
        }

        // Anything else may carry text chosen by a node (wallet-rpc repeats the reason for a rejected
        // broadcast), so it is shown as one short line of plain text, without line breaks, direction overrides
        // or a page of bait.
        return Xrypt.Engine.Money.ForeignText.Clean(m, 200);
    }

    private static bool Has(string message, string fragment) =>
        message.Contains(fragment, StringComparison.OrdinalIgnoreCase);

    /// <summary>How long a lock waits for the files of a backend; a scan step in progress finishes
    /// first.</summary>
    internal static readonly TimeSpan TakeFilesTimeout = TimeSpan.FromSeconds(20);

    /// <summary>Returns the files of this backend for a later backend to resume from, or null when it has
    /// none to give (not open, gone, or not within <see cref="TakeFilesTimeout"/>), in which case that
    /// wallet scans again.</summary>
    private async Task<WalletFiles?> TakeFilesAsync()
    {
        try
        {
            return await TakeBackendFilesAsync();
        }
        catch (Exception ex)
        {
            Log.InfoOnce("sync-take", "Sync progress of a wallet could not be taken: " + ex.GetType().Name);
            return null;
        }
    }

    /// <summary>Works like <see cref="TakeFilesAsync"/> but lets a failure through, so a secure wallet can say why its
    /// files were not kept. Taking the files closes the wallet in its backend.</summary>
    private async Task<WalletFiles?> TakeBackendFilesAsync()
    {
        if (TakeFilesForCheck is { } check)
        {
            return await check();
        }

        if (!_wallet.IsOpen || _wallet.BackendExited)
        {
            return null;
        }

        using var timeout = new CancellationTokenSource(TakeFilesTimeout);
        return await _wallet.TakeFilesAsync(timeout.Token);
    }

    /// <summary>Gets whether this screen has been disposed and its backend stopped (for the
    /// checks).</summary>
    internal bool IsDisposedForCheck => _disposed;

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        AppServices.Instance.Tor.PropertyChanged -= OnTorChanged;
        AppServices.Instance.Rates.Changed -= OnRatesChanged;
        StopHoldTimers();
        AppServices.Instance.HistoryLayoutChanged -= OnHistoryLayoutChanged;

        try { await _cts.CancelAsync(); } catch { }

        // A start still in progress ends at its next step now (it opens nothing once canceled). Waiting for it
        // ensures it neither creates a backend after the one stopped below nor finds the token source and gate
        // disposed.
        try { await _starting; } catch { }

        foreach (Task? loop in new[] { _autoRefreshLoop, _nodeWatchLoop })
        {
            if (loop is not null)
            {
                try { await loop; } catch { }
            }
        }

        // With Remember sync progress on, the backend files go to the profile, which stores them at the lock. Those of
        // a secure wallet never do; they go to the folder the user picked, if any, and are otherwise shredded with
        // the session folder.
        if (_secure is not null)
        {
            if (await KeepSecureFilesAsync(WriteLimitForCheck ?? TakeFilesTimeout) is { } problem)
            {
                _profile.NoteLockProblem(problem); // reported to this profile at its next unlock, never on the lock screen
            }
        }
        else if (_profile.KeepsSyncProgressOf(WalletId) && (await TakeFilesAsync() ?? _resume) is { } files)
        {
            // A restart that this lock interrupted holds the files already, and its backend is gone.
            _resume = ReferenceEquals(files, _resume) ? null : _resume;
            _profile.Take(_secrets, files);
        }

        _resume?.Dispose();
        _resume = null;
        if (!_secureFiles.IsLate) // a write that its drive does not end zeroes them itself, and the lock goes on
        {
            await _secureFiles.DropAsync(); // zeroes files still held after a failed write, once any write in progress ends
        }

        ReleaseSecureFolder();
        _secure?.Dispose();

        try
        {
            await _wallet.DisposeAsync();
        }
        catch (Exception ex)
        {
            // A hung monero-wallet-rpc during teardown must not make Lock appear to do nothing or
            // break the app shutdown; the process kill is already done on a best-effort basis.
            Log.WarnOnce("wallet-dispose", "Disposing the wallet service failed: " + ex.GetType().Name);
        }

        WipeRevealedSecrets();
        CloseOffline();
        _refreshGate.Dispose();
        _cts.Dispose();
    }
}

/// <summary>The outcome of the last send attempt, which decides how the result is shown.</summary>
public enum SendOutcome
{
    None,

    /// <summary>Broadcast to the node.</summary>
    Sent,

    /// <summary>May or may not have reached the network; check History before trying again.</summary>
    NeedsCheck,

    /// <summary>Nothing was sent (invalid input, or the transaction failed to build).</summary>
    Failed,
}
