using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>A payment request from outside the app: a monero: link or the Browser link.</summary> <param
/// name="Origin">The page the Browser link reports it came from (scheme://host[:port]), or empty.</param>
public sealed record OutsidePayment(string Uri, CompanionCaller Via, string Origin)
{
    /// <summary>Gets the source as the Send tab names it. A plain http page is shown with its scheme and
    /// port and flagged, because anyone on the network path could have altered what it displayed.</summary>
    public string Source => Via == CompanionCaller.Link
        ? "a monero: link"
        : CompanionProtocol.IsInsecureOrigin(Origin)
            ? "your browser (" + CompanionProtocol.SiteForDisplay(Origin, includeScheme: true) + ", not encrypted)"
            : "your browser" + (CompanionProtocol.SiteForDisplay(Origin) is { Length: > 0 } host ? " (" + host + ")" : string.Empty);

    /// <summary>Gets who the request's own words are attributed to, as the quote block names them ("shop.example"): the page
    /// the Browser link reports, or the link itself. The page is a claim of the browser extension, not something Xrypt
    /// checked, which the block says after the words.</summary>
    public string Speaker => Via == CompanionCaller.Link
        ? "A monero: link"
        : CompanionProtocol.IsInsecureOrigin(Origin)
            ? CompanionProtocol.SiteForDisplay(Origin, includeScheme: true) + " (not encrypted)"
            : CompanionProtocol.SiteForDisplay(Origin) is { Length: > 0 } host ? host : "Your browser";
}

/// <summary>The outcome of a payment request from outside.</summary>
public enum PaymentOffer
{
    /// <summary>It is now in the Send tab.</summary>
    Shown,

    /// <summary>The vault is locked; it opens in the Send tab after the next unlock.</summary>
    AfterUnlock,

    /// <summary>Settings (or Add a wallet) is open; it opens when the wallet is back on screen.</summary>
    Waiting,

    /// <summary>It would have replaced the user's work in the Send tab, so it waits behind Open it.</summary>
    Held,

    /// <summary>A payment is being confirmed or sent, so nothing changed.</summary>
    Confirming,

    /// <summary>The Send form holds a payment the user started (typed, pasted or picked), so nothing changed.</summary>
    FormInUse,

    /// <summary>The last payment may have left and waits to be checked, so nothing changed.</summary>
    CheckLastPayment,

    /// <summary>The wallet on screen is watch-only and cannot pay.</summary>
    WatchOnly,

    /// <summary>The wallet on screen is a secure wallet, which accepts nothing from
    /// outside.</summary>
    SecureWallet,

    /// <summary>No vault exists yet, nor a copy of a missing one.</summary>
    NoVault,
}

/// <summary>The app state as the Browser link may know it.</summary>
public sealed record CompanionStatus(string State, string? Network, bool WatchOnly, bool Ready);

/// <summary>A new receive address for the Browser link, or the reason there is none.</summary>
public sealed record CompanionAddress(string? Address, string Network, CompanionError? Error);

public sealed partial class MainWindowViewModel : ViewModelBase
{
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsSettingsButton))]
    private ViewModelBase _current;

    /// <summary>Gets whether Settings is showing, which hides the gear (it would do nothing).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsSettingsButton))]
    private bool _settingsOpen;

    /// <summary>Gets whether a destroy is due, running or waiting for a file in use; no password is accepted anywhere
    /// until it completes.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowsSettingsButton))]
    private bool _destroying;

    /// <summary>Gets whether the gear is shown: not over Settings, not while a destroy is pending (the Settings gate
    /// takes a password), and not while a new vault is written, since the lock screen that follows would take the place
    /// of the Settings and of what was changed in them.</summary>
    public bool ShowsSettingsButton => !SettingsOpen && !Destroying && Current is not CreateWalletViewModel { Sealing: true };

    private ProfileViewModel? _profile;

    /// <summary>The remaining work of the last lock (backends stopping, the last save, the session
    /// closing); nothing opens or replaces the vault until it has finished.</summary>
    private Task _closing = Task.CompletedTask;

    /// <summary>The profile whose lock has not finished, which still holds the vault key and the wallets' secrets, so a sleep
    /// that comes now can take them.</summary>
    private ProfileViewModel? _closingProfile;

    /// <summary>A payment request waiting for the wallet to come on screen (after an unlock, or once
    /// Settings closes), when it arrived (monotonic milliseconds), and the wallet open at that moment (none
    /// while locked, in which case whichever wallet opens takes it).</summary>
    private OutsidePayment? _pendingPayment;

    private long _pendingSince;
    private WalletViewModel? _pendingWallet;

    /// <summary>Whether the waiting request arrived while a profile was open, so it is dropped when that profile locks.</summary>
    private bool _pendingFromSession;

    /// <summary>A waiting or held request older than this is dropped instead of opened, because by then it
    /// is no longer what the user just clicked.</summary>
    internal static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Creates a shell showing <paramref name="screen"/> without the startup flow, for UI snapshots and tests
    /// only.</summary>
    internal MainWindowViewModel(ViewModelBase screen) => _current = screen;

    public MainWindowViewModel()
    {
        // A destroy left unfinished by the last run completes first, silently: the lock screen with its field disabled
        // until it is done, then the startup splash as on any start (it finds no vault).
        AttemptLimiter guard = AppServices.Instance.AttemptLimiter;
        if (guard.DestroyPending)
        {
            _current = BuildUnlock(guard, held: true);
            _ = DestroyAsync(guard, () => Current = BuildStartup());
        }
        else
        {
            _current = BuildStartup();
        }
    }

    /// <summary>Shows the startup splash, which runs the node and binary checks in the background, then moves to
    /// vault creation (no vault) or unlock (a vault, or a copy of a missing one).</summary>
    private StartupViewModel BuildStartup()
    {
        var startup = new StartupViewModel();
        startup.Ready += () =>
        {
            // Settings opened over the splash keep the screen, and closing them builds the next
            // one.
            if (ReferenceEquals(Current, startup))
            {
                Current = BuildUnlockOrCreate();
            }
        };
        startup.SettingsRequested += OpenSettings;
        return startup;
    }

    /// <summary>Shows the lock screen. While a destroy is due or running it is always held: whatever navigation builds
    /// it (Back, an idle close, a lock, Settings closing), it accepts no password until the destroy
    /// completes.</summary>
    private UnlockViewModel BuildUnlock(AttemptLimiter? guard = null, bool held = false)
    {
        var vm = new UnlockViewModel(_closing, guard) { PendingRequestNote = PendingNote(), Held = held || Destroying };
        vm.Unlocked += OnUnlocked;
        vm.DestroyDue += DestroyNow;
        vm.PendingRequestDismissed += () => _pendingPayment = null;
        vm.NewVaultRequested += () =>
        {
            if (ReferenceEquals(Current, vm))
            {
                Current = BuildCreate(canGoBack: true);
            }
        };
        return vm;
    }

    /// <summary>Shows the lock screen when there is a vault to open, or a copy of one whose file is gone, and vault
    /// creation otherwise.</summary>
    private ViewModelBase BuildUnlockOrCreate()
    {
        string path = AppServices.Instance.VaultPath;
        return VaultStore.IsLockedHere(path) ? BuildUnlock() : BuildCreate();
    }

    /// <summary>Builds the lock screen as the shell does, counting with <paramref name="guard"/> (for the
    /// checks).</summary>
    internal void ShowUnlockForCheck(AttemptLimiter guard) => Current = BuildUnlock(guard);

    // ------------------------------------------------------------------ automatic destroy

    /// <summary>Gets or sets how long a destroy that found a file in use waits before retrying (a check sets its
    /// own).</summary>
    internal TimeSpan DestroyRetry { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Gets or sets the destroy operation (a check supplies one that finds a file in
    /// use).</summary>
    internal Func<string, Action, Action, Task> Destroy { get; set; } = VaultEraser.DestroyAsync;

    /// <summary>Handles a wrong password on the lock screen, the Settings gate or Settings opened from it that reached
    /// the automatic destroy count. It acts on whatever is on screen at that moment, because nothing may drop it. The
    /// screen that took the password shows only the usual wrong password text, with its field disabled, while the vault
    /// goes; any other screen gives way to a held lock screen. A plain Create your vault screen follows.</summary>
    private void DestroyNow(AttemptLimiter guard)
    {
        SettingsOpen = false; // Settings is no longer considered open (no idle close back to a lock screen that accepts passwords)
        if (Current is not (SettingsGateViewModel { Held: true } or UnlockViewModel { Held: true }))
        {
            Current = BuildUnlock(guard, held: true);
        }

        _ = DestroyAsync(guard, () => Current = BuildCreate());
    }

    /// <summary>Destroys the vault, then runs <paramref name="after"/>. A file in use (held by another program) fails
    /// closed: the lock screen with its field disabled, a retry every <see cref="DestroyRetry"/> and at every start
    /// (the guard keeps the destroy pending), and no message. Nothing is logged.</summary>
    private async Task DestroyAsync(AttemptLimiter guard, Action after)
    {
        if (Destroying)
        {
            return;
        }

        Destroying = true;
        while (true)
        {
            try
            {
                try
                {
                    await _closing; // the save of the last lock may still be writing the vault
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // the lock had its own problem; the files go regardless
                }

                await Destroy(AppServices.Instance.VaultPath, guard.MarkDestroyPending, guard.CompleteDestroy);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (Current is not UnlockViewModel { Held: true })
                {
                    SettingsOpen = false;
                    Current = BuildUnlock(guard, held: true);
                }

                await Task.Delay(DestroyRetry);
            }
        }

        Destroying = false;
        after();
    }

    /// <summary>Receives any input from the window; postpones the idle lock while a wallet is open, and the closing
    /// of Settings opened from the lock screen.</summary>
    public void NotifyActivity()
    {
        _profile?.NotifyActivity();
        _lockedSettingsIdle.Input(AppServices.Instance.AutoLockMinutes, LockedScreenBusy, Clock(), DateTime.UtcNow);
    }

    // ------------------------------------------------------------------ Settings opened from the lock screen

    /// <summary>Gets or sets the monotonic clock for the idle close of locked Settings; a check can supply its
    /// own.</summary>
    internal Func<long> Clock { get; set; } = SteadyClock.Now;

    private readonly IdleWatch _lockedSettingsIdle = new(SteadyClock.Now(), DateTime.UtcNow);
    private DispatcherTimer? _lockedSettingsTimer;

    /// <summary>Gets whether the timer of the idle watch runs (for the checks).</summary>
    internal bool IdleWatchRunning => _lockedSettingsTimer is not null;

    /// <summary>Watches the Settings gate, or the Settings it opened, while no wallet is open, the same way a
    /// wallet is watched: the idle lock time closes them (back to the lock screen), as it would lock a
    /// wallet.</summary>
    private void WatchLockedSettings()
    {
        _lockedSettingsIdle.Restart(Clock(), DateTime.UtcNow);
        if (_lockedSettingsTimer is null && Dispatcher.UIThread.CheckAccess())
        {
            _lockedSettingsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
            _lockedSettingsTimer.Tick += (_, _) => CloseIdleLockedSettings();
            _lockedSettingsTimer.Start();
        }
    }

    /// <summary>Gets whether Settings or their gate are open from the lock screen (no wallet open, a vault on this
    /// computer).</summary>
    private bool LockedSettingsOpen => SettingsOpen && _profile is null && Current is SettingsViewModel or SettingsGateViewModel;

    /// <summary>Gets whether the screen the watch would close is at work. A vault being created, a change being written, or
    /// a Tor or monero-wallet-rpc download finishes first, because closing would drop the edits and leave the install
    /// running for a screen that no longer exists.</summary>
    private bool LockedScreenBusy => Current is CreateWalletViewModel { Busy: true }
        or SettingsViewModel { Busy: true } or SettingsViewModel { TorSetup.Installing: true } or SettingsViewModel { Setup.Installing: true }
        or SettingsGateViewModel { Busy: true };

    /// <summary>Runs one turn of the watch: after an idle period as long as the lock time (0 means off), Settings
    /// and their gate close and their input is discarded. Returns true when they were closed.</summary>
    internal bool CloseIdleLockedSettings()
    {
        // The first-vault create screen can show new seeds and the passwords being chosen, so the idle time clears it
        // as a lock would (the screen stays, empty).
        if (Current is CreateWalletViewModel && _profile is null)
        {
            if (!_lockedSettingsIdle.IsDue(AppServices.Instance.AutoLockMinutes, LockedScreenBusy, Clock(), DateTime.UtcNow))
            {
                return false;
            }

            ScrubUiSecretsForLock(closeLockedSettings: false);
            _lockedSettingsIdle.Restart(Clock(), DateTime.UtcNow); // cleared once, then again only after another idle period
            return true;
        }

        if (!LockedSettingsOpen)
        {
            _lockedSettingsTimer?.Stop();
            _lockedSettingsTimer = null;
            return false;
        }

        if (!_lockedSettingsIdle.IsDue(AppServices.Instance.AutoLockMinutes, LockedScreenBusy, Clock(), DateTime.UtcNow))
        {
            return false;
        }

        Log.Info("Closing Settings after the idle time.");
        _lockedSettingsTimer?.Stop();
        _lockedSettingsTimer = null;
        ScrubUiSecretsForLock(closeLockedSettings: true);
        return true;
    }

    /// <summary>Zeroes the password and seed buffers of the UI synchronously when locking, sleeping or shutting
    /// down.</summary>
    internal void ScrubUiSecretsForLock(bool closeLockedSettings)
    {
        Controls.SecretTextBox.ScrubEditBuffer();
        Controls.SecretText.ClearAll();
        if (Current is CreateWalletViewModel create)
        {
            create.Leave();
        }
        else if ((Current as AddWalletViewModel ?? _addWalletUnderSettings) is { } add)
        {
            add.ScrubForLock(); // on screen, or waiting behind Settings
        }
        else if (Current is SecureWalletViewModel secure)
        {
            secure.Leave();
        }

        if (closeLockedSettings && SettingsOpen && _profile is null)
        {
            NextUnlockWaitsFor((Current as SettingsViewModel)?.VaultWork);
            SettingsOpen = false;
            Current = BuildUnlockOrCreate();
        }

        Controls.DrawnText.ClearSoon(collect: _profile is null); // an open profile is collected once its lock has ended
    }

    /// <summary>Locks as the Lock button of the wallet screen does, from whatever screen shows (Ctrl+L). Returns false when no
    /// vault is open, a lock under way included.</summary>
    internal bool LockNow()
    {
        if (_profile is not { } profile)
        {
            return false;
        }

        profile.LockCommand.Execute(null);
        return true;
    }

    /// <summary>Locks now, as Ctrl+L would, because the system locked the session. The computer keeps running, so
    /// the lock takes as long as it needs (backends stopped, files shredded, sync progress kept when
    /// enabled).</summary>
    public void LockForSystem()
    {
        ScrubUiSecretsForLock(closeLockedSettings: true);
        LeaveUnlockUnderWay();
        if (_profile is { } profile)
        {
            _ = LockLoggedAsync(profile, "the system locked");
        }
    }

    /// <summary>Handles the system going to sleep or hibernation, which does not wait for anything the handler
    /// defers: the backends are ended and the vault key is zeroed here, before this returns, also those of a lock that
    /// has not finished, and the rest of the lock (shredding their files) follows. Call it on the UI thread.</summary>
    public void LockForSleep()
    {
        try
        {
            ScrubUiSecretsForLock(closeLockedSettings: true);
            LeaveUnlockUnderWay();
        }
        catch (Exception ex)
        {
            // The backends are ended and the key zeroed below whatever happened here.
            Log.Error("Clearing the screens before sleep did not finish cleanly", ex);
        }

        if ((_profile ?? _closingProfile) is { } holding)
        {
            try
            {
                holding.StopForSleep();
            }
            catch (Exception ex)
            {
                Log.Error("Ending the backends before sleep did not finish cleanly", ex);
            }
        }
        else
        {
            // Even with no vault open, a backend started by the create or restore screen may hold a seed.
            Xrypt.Engine.Rpc.MoneroWalletService.KillAllBackendsNow();
        }

        if (_profile is { } profile)
        {
            _ = LockLoggedAsync(profile, "the computer went to sleep");
        }

        try
        {
            Controls.DrawnText.ClearBeforeSleep(); // the wallet has left the screen
        }
        catch (Exception ex)
        {
            Log.Error("Clearing the drawn text before sleep did not finish cleanly", ex);
        }
    }

    /// <summary>Replaces a lock screen whose password is still being checked with a new one, as Settings opening over
    /// it does, so that the check opens nothing (<see cref="UnlockViewModel.Leave"/>) and no wallet opens on a
    /// computer that has just locked or gone to sleep. The next lock screen asks for the password again.</summary>
    private void LeaveUnlockUnderWay()
    {
        if (Current is UnlockViewModel { Busy: true } unlock)
        {
            NextUnlockWaitsFor(unlock.UnderWay);
            Current = BuildUnlock();
        }
    }

    /// <summary>Lets the next password check wait for work at the vault whose screen a lock takes away. Both read the whole
    /// file first and write it back seconds later, so the one that ends last would undo the other. The wait is over before
    /// the typed password is looked at, so it is the same for every password.</summary>
    private void NextUnlockWaitsFor(Task? work)
    {
        if (work is { IsCompleted: false })
        {
            _closing = Task.WhenAll(_closing, EndedAsync(work));
        }
    }

    private static async Task LockLoggedAsync(ProfileViewModel profile, string why)
    {
        try
        {
            await profile.LockAsync();
            Log.Info("Locked: " + why + ".");
        }
        catch (Exception ex)
        {
            Log.Error("Locking when the system locked did not finish cleanly", ex);
        }
    }

    private CreateWalletViewModel BuildCreate(bool canGoBack = false)
    {
        var vm = new CreateWalletViewModel { CanGoBack = canGoBack };
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(CreateWalletViewModel.Sealing))
            {
                OnPropertyChanged(nameof(ShowsSettingsButton));
            }
        };
        vm.BackRequested += () =>
        {
            if (ReferenceEquals(Current, vm))
            {
                Current = BuildUnlock(); // leaving the create screen discards what was typed or generated on it
            }
        };
        vm.Created += () =>
        {
            // A new vault: wrong passwords typed for the previous one no longer count (the settings
            // remain).
            AppServices.Instance.AttemptLimiter.VaultCreated();
            Current = BuildUnlock();
        };
        WatchLockedSettings(); // the same idle watch clears the create screen
        return vm;
    }

    private void OnUnlocked(OpenVault session)
    {
        if (Destroying)
        {
            session.Dispose(); // never a session on a vault being destroyed
            return;
        }

        // The UI is identical whichever profile was opened, by construction: the vault returns the
        // same kind of profile for both slots, and nothing downstream could tell them apart.
        AttachProfile(new ProfileViewModel(session));
    }

    /// <summary>Puts the newly opened profile on screen (internal so a check can supply one without a vault).</summary>
    internal void AttachProfile(ProfileViewModel profile)
    {
        ClearSessionNotices(); // nothing of the previous profile reaches this one
        _givenToBrowser.Clear();
        ClearPairAsk();
        _profile = profile;
        profile.ActiveChanged += vm =>
        {
            // A switch, or a newly added wallet, comes on screen unless Settings is showing.
            if (ReferenceEquals(_profile, profile) && !SettingsOpen)
            {
                Current = vm;
            }
        };
        profile.Locking += closing =>
        {
            // A manual lock can race the idle lock, so act once.
            if (!ReferenceEquals(_profile, profile))
            {
                return;
            }

            // The wallets leave the screen now, not after their backends stop; until then the
            // screen would remain usable, and a change made on it could no longer be saved.
            ClearPairAsk();
            _profile = null;
            _closingProfile = profile;
            _closing = EndedThenHoldAsync(closing, profile);
            _ = ClearAfterLockAsync(_closing);
            AppServices.Instance.AttemptLimiter.ForgetRefused(); // the counter of the session goes with the profile

            // A held request names its page, so it does not stay on the lock screen. A waiting one
            // that arrived while this profile was open goes too, or it would turn up in whichever
            // profile is unlocked next, the decoy included. Only one that arrived while the program
            // was locked stays (the lock screen only says that one is waiting).
            ClearHeld();
            if (_pendingFromSession)
            {
                _pendingPayment = null;
                _pendingFromSession = false;
            }

            DismissReceiveRequest(); // it names its site as well
            ClearSessionNotices();   // as do the notices about an address, a site or a payment
            _givenToBrowser.Clear(); // and what was handed to the browser
            _pendingWallet = null;

            // When the idle lock fires while Settings is open, the Settings state closes as well;
            // otherwise its Closed handler would later navigate over whatever screen is showing,
            // and the gear would stay hidden on the unlock screen.
            SettingsOpen = false;
            _addWalletUnderSettings?.ScrubForLock(); // it will not be shown again
            _addWalletUnderSettings = null;
            Current = BuildUnlock();

            // A copy whose clear failed earlier is tried again now, also when the wallet screen (whose departure tries
            // too) was not showing: Settings, Add wallet or a browser copy. Not awaited, since the lock before sleep
            // must not wait on a clipboard that another program holds; the clear never throws.
            _ = GuardedClipboard.ClearIfStillOursAsync();
        };
        profile.SettingsRequested += OpenSettings;
        profile.AddWalletRequested += () => OpenAddWallet(profile);
        profile.SecureWalletRequested += () => OpenSecureWallet(profile);
        profile.SessionNotice += text =>
        {
            if (ReferenceEquals(_profile, profile))
            {
                ShowNotice(text, warning: false, session: true);
            }
        };
        profile.SessionNoticeWithdrawn += text =>
        {
            if (ReferenceEquals(_profile, profile))
            {
                RemoveNotice(text);
            }
        };
        SettingsOpen = false; // the wallet takes the screen, so no Settings state may keep the gear hidden or block switches
        Current = profile.Start();
        SayHeldLockProblems(profile);
    }

    /// <summary>What failed for a secure wallet at the last lock, held in memory with the IDs of the wallets of that
    /// profile (random and never stored). It is reported when that profile is unlocked again, and only then.</summary>
    private (HashSet<string> WalletIds, string[] Problems)? _heldLockProblems;

    private async Task EndedThenHoldAsync(Task closing, ProfileViewModel profile)
    {
        await EndedAsync(closing);
        if (ReferenceEquals(_closingProfile, profile))
        {
            _closingProfile = null;
        }

        if (profile.LockProblems is { Length: > 0 } problems)
        {
            _heldLockProblems = (profile.Profile.Wallets.Select(w => w.Id).ToHashSet(StringComparer.Ordinal), problems);
        }
    }

    /// <summary>Clears what the lock left in memory once its last step has returned, so that nothing holds the profile any
    /// more when the collection runs. An unlock does not wait for it.</summary>
    private static async Task ClearAfterLockAsync(Task closed)
    {
        await closed;
        Controls.DrawnText.ClearSoon(collect: true);
    }

    private void SayHeldLockProblems(ProfileViewModel profile)
    {
        if (_heldLockProblems is not { } held || !profile.Profile.Wallets.Exists(w => held.WalletIds.Contains(w.Id)))
        {
            return; // nothing held, or the profile of the other password, which waits for its own
        }

        _heldLockProblems = null;
        foreach (string problem in held.Problems)
        {
            ShowNotice(problem, warning: false, session: true);
        }
    }

    /// <summary>Discards the input of a screen that is left. A create screen is never shown again (closing Settings
    /// builds a new one), nor are the startup splash, an unlock screen, the Settings gate or Settings. An add wallet
    /// screen returns after Settings opened over it (keeping its input until then) and is left for good from anywhere
    /// else, as is the secure wallet screen (a typed passphrase, its keys while the address is shown).</summary>
    partial void OnCurrentChanged(ViewModelBase? oldValue, ViewModelBase newValue)
    {
        if (ReferenceEquals(oldValue, newValue))
        {
            return;
        }

        ClearPairAsk();
        switch (oldValue)
        {
            case StartupViewModel startup:
                startup.Leave();
                break;
            case CreateWalletViewModel create:
                create.Leave();
                break;
            case AddWalletViewModel add when newValue is not SettingsViewModel:
                add.Leave();
                break;
            case UnlockViewModel unlock:
                unlock.Leave();
                break;
            case SettingsGateViewModel gate:
                gate.Leave();
                break;
            case SettingsViewModel settings:
                settings.Leave();
                break;
        }

        if (oldValue is SecureWalletViewModel secure && !ReferenceEquals(secure, newValue))
        {
            secure.Leave();
        }

        Controls.DrawnText.ClearSoon(); // whatever the screen showed
    }

    /// <summary>Hands a payment request that was waiting for the wallet on screen to it, once. One that
    /// waited too long, or arrived while another wallet was open, is dropped and the user is told
    /// why.</summary>
    partial void OnCurrentChanged(ViewModelBase value)
    {
        if (value is not WalletViewModel wallet || _pendingPayment is not { } pending || !ReferenceEquals(_profile?.Active, wallet))
        {
            return;
        }

        WalletViewModel? meantFor = _pendingWallet;
        _pendingPayment = null;
        _pendingWallet = null;
        if (Expired(_pendingSince))
        {
            ShowNotice($"A payment request from {pending.Source} waited too long and was dropped. Open it again if you still want to pay.", warning: false, session: true);
            return;
        }

        if (meantFor is not null && !ReferenceEquals(meantFor, wallet))
        {
            ShowNotice($"A payment request from {pending.Source} arrived while a different wallet was open, so it was not added to this one. Open it again from its source.", warning: false, session: true);
            return;
        }

        try
        {
            if (Deliver(wallet, pending) is (PaymentOffer.Confirming or PaymentOffer.WatchOnly or PaymentOffer.SecureWallet) and var refused)
            {
                PaymentNotOpened(pending, refused);
            }
        }
        catch (Exception ex)
        {
            Log.Error("Opening a waiting payment request failed", ex);
        }
    }

    /// <summary>Shows the add wallet screen, which returns to the new or previous wallet when
    /// done.</summary>
    private void OpenAddWallet(ProfileViewModel profile)
    {
        var add = new AddWalletViewModel(profile);
        add.Canceled += () =>
        {
            if (ReferenceEquals(_profile, profile) && profile.Active is { } active)
            {
                Current = active;
            }
        };
        Current = add;
    }

    /// <summary>Shows the secure wallet screen, which returns to the wallet on screen when left; the secure wallet
    /// takes over the screen once it opens.</summary>
    private void OpenSecureWallet(ProfileViewModel profile)
    {
        if (!ReferenceEquals(_profile, profile) || SettingsOpen)
        {
            return;
        }

        var secure = new SecureWalletViewModel(profile);
        secure.Canceled += () =>
        {
            if (ReferenceEquals(_profile, profile) && ReferenceEquals(Current, secure) && profile.Active is { } active)
            {
                Current = active;
            }
        };
        Current = secure;
    }

    [RelayCommand]
    private void OpenSettings()
    {
        if (!ShowsSettingsButton)
        {
            return; // a vault being destroyed accepts no password, the gate included, and one being written is waited for
        }

        // Locked with a vault on this computer: Settings choose the program that receives the seeds at
        // the next unlock, so they open only after one of the vault passwords.
        if (_profile is null && VaultStore.IsLockedHere(AppServices.Instance.VaultPath))
        {
            NextUnlockWaitsFor((Current as UnlockViewModel)?.UnderWay); // the gear works while a password is being checked
            var gate = new SettingsGateViewModel(AppServices.Instance.VaultPath, _closing);
            gate.DestroyDue += DestroyNow; // whatever is on screen at that moment; a destroy is never dropped
            gate.Opened += () =>
            {
                if (ReferenceEquals(Current, gate))
                {
                    ShowSettings(passwordChecked: true);
                }
            };
            gate.Canceled += () =>
            {
                if (ReferenceEquals(Current, gate))
                {
                    SettingsOpen = false;
                    Current = BuildUnlock();
                }
            };
            SettingsOpen = true; // the gear hides, as for Settings
            Current = gate;
            WatchLockedSettings();
            return;
        }

        ShowSettings(passwordChecked: false);
    }

    private void ShowSettings(bool passwordChecked)
    {
        ViewModelBase before = Current;
        _addWalletUnderSettings = before as AddWalletViewModel;
        var settings = new SettingsViewModel(_profile, _closing, passwordChecked);
        settings.EnhancedSecurityChanged += OnEnhancedSecurityChanged;
        settings.BrowserDisconnected += EndBrowserAsks;
        settings.DestroyDue += DestroyNow; // a password requested in Settings opened from the lock screen
        settings.Closed += () =>
        {
            if (Destroying)
            {
                return; // the held lock screen remains until the destroy completes
            }

            SettingsOpen = false;
            _addWalletUnderSettings = null;

            // With a wallet open, return to it (or to the screen Settings came from). An Add wallet screen that added
            // its wallet in the meantime is done, and that wallet is the open one. Otherwise rebuild the
            // create or unlock screen so it picks up any node or network default just changed in Settings,
            // which the earlier instance would still hold.
            if (_profile is { Active: { } active })
            {
                Current = before is AddWalletViewModel { Added: false } ? before : active;
                if (before is AddWalletViewModel { Added: true } done)
                {
                    done.Leave();
                }
            }
            else
            {
                Current = BuildUnlockOrCreate();
            }
        };

        SettingsOpen = true;
        Current = settings;
    }

    /// <summary>The add wallet screen that Settings opened over; shown again when they close, and scrubbed by a lock in
    /// the meantime.</summary>
    private AddWalletViewModel? _addWalletUnderSettings;

    /// <summary>Returns a task that completes when <paramref name="work"/> has ended in any way, so
    /// a lock that failed to finish cannot keep the vault from opening again.</summary>
    private static async Task EndedAsync(Task work)
    {
        try
        {
            await work;
        }
        catch (Exception ex)
        {
            Log.Error("Locking did not finish cleanly", ex);
        }
    }

    public async Task ShutdownAsync()
    {
        ScrubUiSecretsForLock(closeLockedSettings: false);
        if (_profile is not null)
        {
            await _profile.DisposeAsync();
        }

        await _closing; // a lock still finishing
        await AppServices.Instance.ScratchBackends.StopAllAsync(); // for example a seed being generated
        await AppServices.Instance.Tor.StopAsync(); // last, because wallets above may still be routed through it
    }

    // ------------------------------------------------------------------ Browser link and monero:
    // links

    /// <summary>Takes a payment request from a monero: link or the Browser link. It goes into the Send
    /// tab now when the wallet is on screen (held behind Open it when it would replace the user's work
    /// there), otherwise when the wallet comes on screen (after an unlock, or once Settings
    /// closes).</summary>
    internal PaymentOffer OfferPayment(OutsidePayment payment)
    {
        ArgumentNullException.ThrowIfNull(payment);
        if (!VaultStore.IsLockedHere(AppServices.Instance.VaultPath))
        {
            return PaymentOffer.NoVault;
        }

        if (_profile is null)
        {
            SetPending(payment);
            return PaymentOffer.AfterUnlock;
        }

        if (Current is WalletViewModel wallet && ReferenceEquals(_profile.Active, wallet))
        {
            if (wallet.IsSecureWallet)
            {
                // Answered as when another screen covers the wallet, the same as a request for an address, so the
                // browser cannot tell that a secure wallet is on screen. The request waits for the next wallet the
                // user opens instead, since it was never meant for the secure one.
                SetPending(payment, forAnyWallet: true);
                ShowNotice($"A payment request from {payment.Source} is waiting. A secure wallet accepts no payment requests from outside: switch to a different wallet to review it.", warning: false, session: true);
                return PaymentOffer.Waiting;
            }

            return Deliver(wallet, payment);
        }

        SetPending(payment);
        return PaymentOffer.Waiting;
    }

    /// <summary>Places the request into the Send form of the wallet, or holds it behind Open it when it would replace a
    /// filled form or a payment to check. Confirming and WatchOnly are returned as refusals for the caller to
    /// report.</summary>
    internal PaymentOffer Deliver(WalletViewModel wallet, OutsidePayment payment)
    {
        if (wallet.IsSecureWallet)
        {
            return PaymentOffer.SecureWallet; // never into the Send form of a secure wallet
        }

        // Any local program can open a monero: link. Require a choice even for an empty form.
        // A payment that may have left keeps its own reason, so the note still says to check it first.
        if (payment.Via == CompanionCaller.Link && wallet.CanSpend && !wallet.ShowSendConfirm && !wallet.Sending)
        {
            Hold(wallet, payment, wallet.SendOutcome == SendOutcome.NeedsCheck ? PaymentOffer.CheckLastPayment : PaymentOffer.Held);
            return PaymentOffer.Held;
        }

        PaymentOffer offer = wallet.ApplyPaymentRequest(payment);
        if (offer is PaymentOffer.FormInUse or PaymentOffer.CheckLastPayment)
        {
            Hold(wallet, payment, offer);
            return PaymentOffer.Held;
        }

        return offer;
    }

    private void SetPending(OutsidePayment payment, bool forAnyWallet = false)
    {
        if (_pendingPayment is not null)
        {
            ShowNotice("A newer payment request took the place of one that was waiting.", warning: false, session: true);
        }

        _pendingPayment = payment;
        _pendingSince = Environment.TickCount64;
        _pendingWallet = forAnyWallet ? null : _profile?.Active;
        _pendingFromSession = _profile is not null;
        if (Current is UnlockViewModel unlock)
        {
            unlock.PendingRequestNote = PendingNote();
        }
    }

    /// <summary>Gets the lock screen line, which says only that a request is waiting, because anyone at the computer
    /// can read it.</summary>
    private string PendingNote() => _pendingPayment is not null
        ? "A payment request is waiting. Unlock to review it in the Send tab."
        : string.Empty;

    private static bool Expired(long since) => Environment.TickCount64 - since > (long)PendingLifetime.TotalMilliseconds;

    /// <summary>Takes the monero: link of the launch (the app was started to open it).</summary>
    internal void OfferLaunchLink(string uri)
    {
        var payment = new OutsidePayment(uri, CompanionCaller.Link, string.Empty);
        if (OfferPayment(payment) is (PaymentOffer.Confirming or PaymentOffer.WatchOnly or PaymentOffer.SecureWallet) and var refused)
        {
            PaymentNotOpened(payment, refused);
        }
    }

    /// <summary>Reports a request the wallet could not take, because a link click has no other way to get an
    /// answer.</summary>
    internal void PaymentNotOpened(OutsidePayment payment, PaymentOffer why)
    {
        string reason = why switch
        {
            PaymentOffer.Confirming => "a payment was being confirmed",
            PaymentOffer.WatchOnly => "the open wallet is watch-only",
            PaymentOffer.SecureWallet => "a secure wallet accepts no payment requests from outside. Switch to a different wallet first",
            _ => "it could not be displayed",
        };
        ShowNotice($"A payment request from {payment.Source} was not opened: {reason}. Open it again when you are ready.", warning: false, session: true);
    }

    internal CompanionStatus StatusForCompanion()
    {
        if (_profile is { Active: { } wallet })
        {
            return new CompanionStatus("unlocked", wallet.CompanionNetwork, wallet.IsViewOnly, wallet.IsReady);
        }

        return new CompanionStatus(VaultStore.IsLockedHere(AppServices.Instance.VaultPath) ? "locked" : "setup", null, false, false);
    }

    /// <summary>Creates a new receive address of the wallet on screen. This happens only while the wallet
    /// itself is showing, and only after the user allowed it in the app (Share address); the first
    /// request only asks. The app announces the address across the top of the window with its beginning
    /// and end, for comparison with what the browser shows.</summary>
    internal async Task<CompanionAddress> AddressForCompanionAsync(CompanionCaller via, string label, string origin)
    {
        if (_profile is not { Active: { } wallet })
        {
            return new CompanionAddress(null, string.Empty, VaultStore.IsLockedHere(AppServices.Instance.VaultPath)
                ? new CompanionError(CompanionErrors.Locked, "Unlock Xrypt to receive an address.")
                : new CompanionError(CompanionErrors.NoVault, "Xrypt has no wallet yet. Set one up first."));
        }

        if (!ReferenceEquals(Current, wallet) || wallet.IsSecureWallet)
        {
            if (wallet.IsSecureWallet && ReferenceEquals(Current, wallet))
            {
                // The browser gets the same answer while another screen is open, so nothing reveals that a secure
                // wallet is on screen.
                ShowNotice("Your browser requested a new address. A secure wallet gives no addresses to the browser: switch to a different wallet first.", warning: false, session: true);
            }

            return new CompanionAddress(null, string.Empty, new CompanionError(CompanionErrors.Busy, "Open the wallet in Xrypt (close Settings or any other screen), then ask again."));
        }

        if (!wallet.IsReady)
        {
            return new CompanionAddress(null, string.Empty, new CompanionError(CompanionErrors.NotReady, "The wallet shown is still starting. Try again shortly."));
        }

        string host = SiteShown(origin);
        if (!_receiveGate.TryTake(wallet, via, origin))
        {
            ReceiveAskHold.Start(); // the window comes forward with it, so a click already under way cannot press Share address
            ReceiveAskNote = $"{via} requests a new receive address{(host.Length > 0 ? " for " + host : string.Empty)}. "
                             + $"Click Share address, then ask again in {via} within 2 minutes."
                             + (AppServices.Instance.Settings.CompanionSavesSiteNames ? string.Empty : " Its label will be only “Browser”.");
            return new CompanionAddress(null, string.Empty, new CompanionError(CompanionErrors.Busy,
                "Confirm in Xrypt (Share address), then ask again here."));
        }

        if (_receiveGate.AskedHost is null)
        {
            ReceiveAskNote = string.Empty; // the allowance is used and no other question waits
        }

        if (await wallet.CreateAddressForCompanionAsync(label, origin, AppServices.Instance.Settings.CompanionSavesSiteNames) is not { } address)
        {
            return new CompanionAddress(null, string.Empty, new CompanionError(CompanionErrors.Failed, "Xrypt could not create a new address. The Receive tab explains why."));
        }

        // A lock or a switch happened while the address was being created, so nothing is shown or
        // handed over.
        if (_profile is not { Active: { } still } || !ReferenceEquals(still, wallet) || !ReferenceEquals(Current, wallet))
        {
            return new CompanionAddress(null, string.Empty, new CompanionError(CompanionErrors.Busy, "Open the wallet in Xrypt, then ask again."));
        }

        NoteGivenToBrowser(via, address);
        // The beginning and end the user compares with the extension, shown now in place of the Let in notice it
        // answers.
        ShowNotice($"New address shared with {via}{(host.Length > 0 ? " for " + host : string.Empty)}: {address[..8]}…{address[^8..]}. The extension should display the same beginning and end.",
            warning: false, session: true, supersedable: true, supersedes: true);
        return new CompanionAddress(address, wallet.CompanionNetwork, null);
    }

    // ------------------------------------------------------------------ browser Copy

    /// <summary>The addresses handed to each browser since this profile was unlocked (the last few per browser). The
    /// Copy button of a popup asks the app to place one of them on the clipboard, which it does only for an address
    /// handed to that same browser.</summary>
    private readonly List<(CompanionCaller Via, string Address)> _givenToBrowser = new();

    /// <summary>How many addresses are kept per browser.</summary>
    private const int GivenToBrowserKept = 8;

    internal void NoteGivenToBrowser(CompanionCaller via, string address)
    {
        _givenToBrowser.Remove((via, address));
        _givenToBrowser.Add((via, address));
        if (_givenToBrowser.Count(g => g.Via == via) > GivenToBrowserKept)
        {
            _givenToBrowser.RemoveAt(_givenToBrowser.FindIndex(g => g.Via == via));
        }
    }

    /// <summary>Gets or sets what places text on the clipboard the way the app Copy does (set by the window, which owns
    /// the clipboard).</summary>
    internal Func<string, Task>? CopyToClipboard { get; set; }

    /// <summary>Handles Copy from the browser: an address the app handed to that browser is placed on the clipboard
    /// with the app protection (excluded from clipboard history, watched for a swap, cleared after 30 seconds).
    /// Anything else, a locked app or an unwritable clipboard all produce one refusal that reveals nothing more.
    /// Returns null when it was copied.</summary>
    internal async Task<CompanionError?> CopyGivenAddressAsync(CompanionCaller via, string address)
    {
        var refusal = new CompanionError(CompanionErrors.Busy, "Xrypt did not copy it. Request the address again, then copy it.");
        if (_profile is null || !_givenToBrowser.Contains((via, address)) || CopyToClipboard is not { } copy)
        {
            return refusal;
        }

        try
        {
            await copy(address);
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return refusal;
        }
    }

    // ------------------------------------------------------------------ receive request behind Share
    // address

    /// <summary>Returns a site as the app names it: the host, with scheme and port when they differ from
    /// plain https (an allowance applies to one origin, so the question names it).</summary>
    private static string SiteShown(string origin) =>
        Uri.TryCreate(origin, UriKind.Absolute, out Uri? u) && !(u.Scheme == Uri.UriSchemeHttps && u.IsDefaultPort)
            ? CompanionProtocol.SiteForDisplay(origin, includeScheme: true)
            : CompanionProtocol.SiteForDisplay(origin);

    /// <summary>Holds a browser request for a new address until the user answers (see <see
    /// cref="BridgeRequestGate"/>).</summary>
    private readonly BridgeRequestGate _receiveGate = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasReceiveAsk))]
    private string _receiveAskNote = string.Empty;

    public bool HasReceiveAsk => ReceiveAskNote.Length > 0;

    /// <summary>Gets whether Share address ignores clicks briefly after the request arrives (as Send
    /// now does).</summary>
    private ClickHold? _receiveAskHold;

    private ClickHold ReceiveAskHold => _receiveAskHold ??= new ClickHold(() => OnPropertyChanged(nameof(ReceiveAskHeld)));

    public bool ReceiveAskHeld => _receiveAskHold?.Held ?? false;

    /// <summary>Allows the waiting request with a click (the button ignores key presses, and with Enhanced Security on,
    /// input from other programs is dropped), so the next request from that site gets its address.</summary>
    [RelayCommand]
    private void AllowReceiveRequest()
    {
        if (ReceiveAskHeld)
        {
            return; // it has only just appeared
        }

        string? host = _receiveGate.AskedHost is { } asked ? SiteShown(asked) : null;
        string browser = _receiveGate.AskedCaller is { } caller ? caller.ToString() : "your browser";
        ReceiveAskNote = string.Empty;
        if (_receiveGate.Allow())
        {
            // Replaced by the announcement of the address the browser then receives.
            ShowNotice($"Allowed. Request the address again in {browser}{(host is { Length: > 0 } ? " on " + host : string.Empty)} within 2 minutes.",
                warning: false, session: true, supersedable: true);
        }
        else
        {
            ShowNotice("The request from the browser waited too long and was dropped. Ask again from the browser.", warning: false, session: true);
        }
    }

    [RelayCommand]
    private void DismissReceiveRequest()
    {
        _receiveGate.Clear();
        ReceiveAskNote = string.Empty;
    }

    // ------------------------------------------------------------------ first contact of a browser
    // extension

    /// <summary>Gets the extension waiting for an answer (CompanionAccess.PairingKey), or
    /// null.</summary>
    private string? _pairKey;

    /// <summary>Gets the browser whose extension waits for an answer.</summary>
    private CompanionCaller _pairVia;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPairAsk))]
    private string _pairAskNote = string.Empty;

    public bool HasPairAsk => PairAskNote.Length > 0;

    private DispatcherTimer? _pairTimer;
    private long _pairStarted;
    private DateTime _pairStartedUtc;

    private void ClearPairAsk()
    {
        _pairTimer?.Stop();
        _pairTimer = null;
        _pairKey = null;
        PairAskNote = string.Empty;
    }

    internal void ExpirePairAsk()
    {
        if (_pairKey is not null && (_profile is null || Current is not WalletViewModel ||
            SteadyClock.ElapsedSince(_pairStarted, _pairStartedUtc, Clock(), DateTime.UtcNow) >= TimeSpan.FromMinutes(1)))
        {
            ClearPairAsk();
        }
    }

    private ClickHold? _pairAskHold;

    private ClickHold PairAskHold => _pairAskHold ??= new ClickHold(() => OnPropertyChanged(nameof(PairAskHeld)));

    /// <summary>Gets whether the allow button ignores clicks briefly after the question appears (the window comes
    /// forward with it).</summary>
    public bool PairAskHeld => _pairAskHold?.Held ?? false;

    /// <summary>Asks about the extension of a connected browser on its first contact ("A browser extension asks to
    /// connect", with the browser and the extension ID) until the user lets it in or turns it away. Returns true
    /// when the question now shows because of this call (the caller brings the window forward), and false when it
    /// was already showing for this extension or there is nothing to ask; asking again changes nothing, raises no
    /// window and does not restart the hold on the button.</summary>
    internal bool AskToPair(CompanionCaller via)
    {
        ExpirePairAsk();
        if (_profile is null || Current is not WalletViewModel || CompanionAccess.PairingKey(via) is not { } key)
        {
            return false;
        }

        if (PairAskNote.Length > 0 && _pairKey == key)
        {
            return false;
        }

        ClearPairAsk();
        _pairKey = key;
        _pairVia = via;
        _pairStarted = Clock();
        _pairStartedUtc = DateTime.UtcNow;
        _pairTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _pairTimer.Tick += (_, _) => ExpirePairAsk();
        _pairTimer.Start();
        PairAskHold.Start();
        PairAskNote = $"A browser extension asks to connect: {via} extension {CompanionAccess.ExtensionIds(via)}. "
                      + "Click Allow only if you used the Xrypt Browser link in that browser a moment ago. It can then request the state of the app, "
                      + "open payment requests that you confirm here, and request new addresses.";
        return true;
    }

    /// <summary>Handles a disconnected browser (in Settings, or its registration removed outside the app): its pairing
    /// question, its address question and its allowance end with it, so no answer button remains on screen for a
    /// connection that is gone. Those of other browsers remain.</summary>
    internal void EndBrowserAsks(CompanionCaller via)
    {
        if (_pairKey is not null && _pairVia == via)
        {
            ClearPairAsk();
        }

        if (_receiveGate.AskedCaller == via)
        {
            ReceiveAskNote = string.Empty;
        }

        _receiveGate.Forget(via);
    }

    [RelayCommand]
    private void AllowExtension() => AnswerPairing(allow: true);

    [RelayCommand]
    private void DenyExtension() => AnswerPairing(allow: false);

    private void AnswerPairing(bool allow)
    {
        ExpirePairAsk();
        if (allow && PairAskHeld)
        {
            return; // it has only just appeared
        }

        AppSettings s = AppServices.Instance.Settings;
        if (_pairKey is not { } key || CompanionAccess.BrowserKey(_pairVia) is not { } browser || !s.ConnectedBrowsers.Contains(browser))
        {
            ClearPairAsk();
            return;
        }

        s.AllowedExtensions.Remove(key);
        s.RefusedExtensions.Remove(key);
        (allow ? s.AllowedExtensions : s.RefusedExtensions).Add(key);
        ClearPairAsk();
        TrySaveSettings();
        ShowNotice(allow
            ? "The extension is allowed. Use it again in the browser. Disconnecting the browser in Settings withdraws this."
            : "The extension is denied, and Xrypt does not answer it. Disconnect and connect the browser in Settings to be asked again.", warning: false);
    }

    // ------------------------------------------------------------------ request held behind Open it

    /// <summary>Gets a payment request that would have replaced the user's work in the Send tab (a filled
    /// form, a payment to check). It waits for the wallet it came for until the user opens it (with Enhanced
    /// Security on, only the user's own input can) or dismisses it.</summary>
    private OutsidePayment? _heldPayment;

    private WalletViewModel? _heldWallet;
    private long _heldSince;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHeldRequest))]
    private string _heldRequestNote = string.Empty;

    public bool HasHeldRequest => HeldRequestNote.Length > 0;

    /// <summary>Gets whether Open it ignores clicks briefly after a request is held or replaced (as
    /// Share address and Send now do), because it appears due to an outside event and pushes the screen
    /// down.</summary>
    private ClickHold? _heldOpenHold;

    private ClickHold HeldOpenHold => _heldOpenHold ??= new ClickHold(() => OnPropertyChanged(nameof(HeldOpenHeld)));

    public bool HeldOpenHeld => _heldOpenHold?.Held ?? false;

    private void Hold(WalletViewModel wallet, OutsidePayment payment, PaymentOffer why)
    {
        bool replacing = _heldPayment is not null;
        (_heldPayment, _heldWallet, _heldSince) = (payment, wallet, Environment.TickCount64);
        HeldOpenHold.Start();
        if (why == PaymentOffer.Held)
        {
            HeldRequestNote = "Open this payment request? The link will replace the details in Send."
                              + (replacing ? " This link replaced an earlier request." : string.Empty);
            return;
        }

        string reason = why == PaymentOffer.CheckLastPayment
            ? "the Send tab holds a payment that may have left already"
            : "the Send form holds a payment you began";
        HeldRequestNote = $"A payment request from {payment.Source} is waiting, because {reason}. Click Open it to place it in the Send form instead."
                          + (replacing ? " It took the place of an earlier request." : string.Empty);
    }

    private void ClearHeld()
    {
        _heldPayment = null;
        _heldWallet = null;
        HeldRequestNote = string.Empty;
    }

    [RelayCommand]
    private void OpenHeldRequest()
    {
        if (_heldPayment is not { } held || HeldOpenHeld)
        {
            return; // nothing held, or it has only just appeared
        }

        if (Expired(_heldSince))
        {
            ClearHeld();
            ShowNotice($"A payment request from {held.Source} waited too long and was dropped. Open it again if you still want to pay.", warning: false, session: true);
            return;
        }

        if (_heldWallet is not { } wallet || !ReferenceEquals(Current, wallet) || !ReferenceEquals(_profile?.Active, wallet))
        {
            ShowNotice("Return to the wallet the request was meant for (close Settings or any other screen), then open it.", warning: false, session: true);
            return; // it stays held
        }

        ClearHeld();
        if (wallet.ApplyPaymentRequest(held, userChose: true) is not PaymentOffer.Shown and var refused)
        {
            PaymentNotOpened(held, refused);
        }
    }

    [RelayCommand]
    private void DismissHeldRequest() => ClearHeld();

    // ------------------------------------------------------------------ notices (top of the window)

    /// <summary>Gets the message shown across the top of every screen about something the app noticed in its
    /// own setup.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNotice))]
    private string _notice = string.Empty;

    [ObservableProperty] private bool _noticeIsWarning;

    /// <summary>Gets whether the notice concerns something Settings can fix, so it offers to open
    /// them.</summary>
    [ObservableProperty] private bool _noticeOffersSettings;

    /// <summary>Gets whether the visible notice was built from the open profile (a site, an address, a
    /// payment); it goes when the profile locks, so neither the lock screen nor the next profile shows
    /// it.</summary>
    private bool _noticeIsSession;

    /// <summary>Gets whether the visible notice is one a later announcement replaces (see
    /// <c>supersedable</c>).</summary>
    private bool _noticeIsSupersedable;

    public bool HasNotice => Notice.Length > 0;

    /// <summary>The notices waiting behind the visible one (one at a time; warnings first).</summary>
    private readonly List<(string Text, bool Warning, bool OffersSettings, bool Session, bool Supersedable)> _queuedNotices = new();

    /// <summary>Gets "1 other notice" or "3 other notices", shown next to the visible notice while others wait; empty
    /// otherwise.</summary>
    public string NoticesWaitingText => _queuedNotices.Count switch
    {
        0 => string.Empty,
        1 => "1 other notice",
        int n => $"{n} other notices",
    };

    private void QueueChanged() => OnPropertyChanged(nameof(NoticesWaitingText));

    /// <param name="session">Whether the notice was built from the open profile (a wallet, an address, a site or
    /// a payment) and is removed at the lock. Notices about the app itself (setup, integrity check, clipboard)
    /// remain.</param> <param name="supersedable">Whether a later announcement answers this step (the browser
    /// was allowed to ask) and takes its place, visible or waiting.</param> <param name="supersedes">Whether it
    /// is shown at once (only a visible warning keeps the slot, with this one next): every supersedable notice
    /// goes, and a visible plain notice waits behind it.</param>
    internal void ShowNotice(string text, bool warning, bool offersSettings = false, bool session = false,
        bool supersedable = false, bool supersedes = false)
    {
        if (text == Notice || _queuedNotices.Any(n => n.Text == text))
        {
            return;
        }

        if (supersedes)
        {
            _queuedNotices.RemoveAll(n => n.Supersedable);
            if (HasNotice && NoticeIsWarning && !_noticeIsSupersedable)
            {
                _queuedNotices.Insert(0, (text, warning, offersSettings, session, supersedable));
                QueueChanged();
                return;
            }

            if (HasNotice && !_noticeIsSupersedable)
            {
                _queuedNotices.Insert(0, (Notice, NoticeIsWarning, NoticeOffersSettings, _noticeIsSession, false));
            }

            (NoticeIsWarning, NoticeOffersSettings, _noticeIsSession, _noticeIsSupersedable, Notice) = (warning, offersSettings, session, supersedable, text);
            QueueChanged();
            return;
        }

        if (HasNotice && (NoticeIsWarning || !warning))
        {
            _queuedNotices.Add((text, warning, offersSettings, session, supersedable));
            QueueChanged();
            return;
        }

        if (HasNotice)
        {
            _queuedNotices.Insert(0, (Notice, NoticeIsWarning, NoticeOffersSettings, _noticeIsSession, _noticeIsSupersedable)); // a warning goes first
        }

        (NoticeIsWarning, NoticeOffersSettings, _noticeIsSession, _noticeIsSupersedable, Notice) = (warning, offersSettings, session, supersedable, text);
        QueueChanged();
    }

    /// <summary>Removes every notice built from a profile, visible or waiting, at a lock and again when the
    /// next profile opens, so the unlock screen and the next profile never carry what the previous one was
    /// doing.</summary>
    internal void ClearSessionNotices()
    {
        _queuedNotices.RemoveAll(n => n.Session);
        if (HasNotice && _noticeIsSession)
        {
            NextNotice();
        }

        QueueChanged();
    }

    /// <summary>Warns that an address copied from Xrypt was replaced on the clipboard by another
    /// address (and cleared), meaning clipboard swapping malware is running. It stays until
    /// dismissed.</summary>
    internal const string ClipboardSwapNotice =
        "A different program has just swapped the address you copied for another one, and Xrypt cleared it. " + ClipperAdvice;

    /// <summary>The same when the clipboard could not be cleared, so the other address can still be pasted.</summary>
    internal const string ClipboardSwapLeftNotice =
        "A different program has just swapped the address you copied for another one, and Xrypt could not clear it. The other " +
        "address may still be on the clipboard. " + ClipperAdvice;

    private const string ClipperAdvice =
        "Software that replaces copied addresses (a clipper) is running on this computer. Do not paste addresses here until " +
        "it is gone, and check each character of any address you share or pay.";

    internal void ClipboardSwapped(bool cleared)
    {
        RemoveNotice(cleared ? ClipboardSwapLeftNotice : ClipboardSwapNotice);
        ShowNotice(cleared ? ClipboardSwapNotice : ClipboardSwapLeftNotice, warning: true);
    }

    /// <summary>Removes a notice that no longer applies, visible or waiting.</summary>
    private void RemoveNotice(string text)
    {
        _queuedNotices.RemoveAll(n => n.Text == text);
        if (Notice == text)
        {
            NextNotice();
        }

        QueueChanged();
    }

    private void NextNotice()
    {
        if (_queuedNotices.Count == 0)
        {
            _noticeIsSession = _noticeIsSupersedable = false;
            Notice = string.Empty;
            return;
        }

        (string text, bool warning, bool offersSettings, bool session, bool supersedable) = _queuedNotices[0];
        _queuedNotices.RemoveAt(0);
        (NoticeIsWarning, NoticeOffersSettings, _noticeIsSession, _noticeIsSupersedable, Notice) = (warning, offersSettings, session, supersedable, text);
        QueueChanged();
    }

    [RelayCommand]
    private void DismissNotice() => NextNotice();

    [RelayCommand]
    private void ReviewNotice()
    {
        NextNotice();
        OpenSettings();
    }

    /// <summary>Integrity check notices already shown in this run, so a check repeated when the window
    /// returns to the front does not repeat one the user dismissed.</summary>
    private readonly HashSet<string> _integrityShown = new(StringComparer.Ordinal);

    /// <summary>What the integrity check read: the registration of each watched browser, the link
    /// handler, and whether the Windows choice of app for monero: links overrides it.</summary>
    private sealed record RegistrationReport(
        List<(string Browser, string Key, RegistrationCheck Check, FingerprintMatch File, string? Elsewhere)> Browsers,
        RegistrationState Links,
        bool LinksOverridden,
        bool OwnKnown,
        FingerprintMatch OwnFile);

    /// <summary>The SHA-256 of the program file itself, read once at start (null when it could not be
    /// read).</summary>
    private static Task<string?>? _ownFingerprint;

    /// <summary>Hashes the running program file now, in the background, before anything could replace it.</summary>
    internal static void FingerprintOwnBinary() =>
        _ownFingerprint ??= AppServices.ExecutablePath is { } exe ? Task.Run(() => BinaryIdentity.Sha256(exe)) : Task.FromResult<string?>(null);

    /// <summary>Runs the integrity check, which confirms that every browser connection and the monero: link handler
    /// this app set up still points to it. A change made behind its back by another program is how something could
    /// pose as Xrypt and hand the browser its own addresses, so the user is warned and shown the program
    /// it now points to. A registration that was removed (as an uninstall does) is mentioned once,
    /// calmly, then forgotten. Files and registry are read off the UI thread with a time limit. It runs
    /// at start and again whenever the window returns to the front.</summary>
    internal async Task CheckRegistrationsAsync()
    {
        if (AppServices.ExecutablePath is not { } exe)
        {
            return;
        }

        AppServices app = AppServices.Instance;
        string[] connected = app.Settings.ConnectedBrowsers.ToArray();
        bool links = app.Settings.OpensMoneroLinks;
        RegistrationReport report;
        try
        {
            report = await Task.Run(() => Inspect(exe, connected, links, app)).WaitAsync(TimeSpan.FromSeconds(10));
        }
        catch (TimeoutException)
        {
            IntegrityNotice("Xrypt could not complete the check of its browser connections, because reading them took too long. Review them in Settings.", warning: true);
            return;
        }

        var gone = new List<string>();
        foreach ((string browser, string key, RegistrationCheck check, FingerprintMatch file, string? elsewhere) in report.Browsers)
        {
            if (check.State == RegistrationState.Elsewhere && elsewhere is not null)
            {
                IntegrityNotice(elsewhere, warning: true);
            }
            else if (check.State == RegistrationState.Registered && OwnFileChanged(report.OwnKnown, file))
            {
                // The path belongs to this app, but the file there is missing, unreadable, a symlink, or
                // replaced.
                IntegrityNotice($"The program file behind your {browser} connection ({ForeignText.Clean(exe, 120)}) changed after Xrypt started. "
                         + "If you have just updated Xrypt, restart it. Otherwise another program may have replaced it to answer your browser instead of Xrypt: "
                         + "close Xrypt, compare the file with the SHA256SUMS of the release, and reinstall if it differs.", warning: true);
            }
            else if (check.State == RegistrationState.NotRegistered)
            {
                gone.Add(browser);
                app.Settings.ConnectedBrowsers.Remove(key);
                SettingsViewModel.ForgetExtension(app.Settings, key == "firefox" ? CompanionBrowser.Firefox : CompanionBrowser.Chrome);
                EndBrowserAsks(key == "firefox" ? CompanionCaller.Firefox : CompanionCaller.Chrome);
            }
        }

        if (links)
        {
            switch (report.Links)
            {
                case RegistrationState.Elsewhere:
                    IntegrityNotice("monero: links do not open with this Xrypt anymore. Installing a different wallet can cause that; if you did not, review it in Settings.", warning: true);
                    break;
                case RegistrationState.NotRegistered:
                    gone.Add("monero: links");
                    app.Settings.OpensMoneroLinks = false;
                    break;
                case RegistrationState.Registered when OwnFileChanged(report.OwnKnown, report.OwnFile):
                    IntegrityNotice($"The program file behind your monero: link handler ({ForeignText.Clean(exe, 120)}) changed after Xrypt started. "
                             + "If you have just updated Xrypt, restart it. Otherwise another program may have replaced it: "
                             + "close Xrypt, compare the file with the SHA256SUMS of the release, and reinstall if it differs.", warning: true);
                    break;
                case RegistrationState.Registered when report.LinksOverridden:
                    IntegrityNotice("Windows opens monero: links with a different app, so the links you click never reach Xrypt. To change it: Windows Settings, Apps, Default apps.", warning: false);
                    break;
            }
        }

        if (gone.Count > 0)
        {
            TrySaveSettings();
            IntegrityNotice($"The Xrypt connection for {string.Join(" and ", gone)} was removed. If that was not you, review it in Settings.", warning: false);
        }
    }

    private static RegistrationReport Inspect(string exe, string[] connected, bool links, AppServices app)
    {
        // A hash that cannot be obtained (unreadable file, too slow) counts as Unknown, which fails safe and warns about
        // nothing.
        FingerprintOwnBinary();
        string? own = _ownFingerprint!.Wait(TimeSpan.FromSeconds(5)) ? _ownFingerprint.Result : null;
        var pass = new FingerprintPass(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        FingerprintMatch FileAt(string? path)
        {
            if (own is null || BinaryIdentity.LocalPath(path) is not { } local)
            {
                return FingerprintMatch.Unknown; // never reaches out to a share or a mapped drive to hash it
            }

            // Read in full on every pass (at most once a minute), never trusted from an earlier pass because
            // size and time look unchanged.
            return BinaryIdentity.Compare(own, pass.Hash(local));
        }

        var browsers = connected.Select(key =>
        {
            CompanionBrowser kind = key == "firefox" ? CompanionBrowser.Firefox : CompanionBrowser.Chrome;
            RegistrationCheck check = BrowserRegistration.Check(kind, exe, app.BrowserPaths, app.UserRegistry);
            FingerprintMatch file = check.State switch
            {
                RegistrationState.Registered => FileAt(exe),
                RegistrationState.Elsewhere => FileAt(check.Target),
                _ => FingerprintMatch.Unknown,
            };
            // Worded here, in the background and within the time limit, because it looks at the file the manifest
            // names, which may sit on a mount that never answers.
            string? elsewhere = check.State == RegistrationState.Elsewhere ? Changed(kind.ToString(), check, file) : null;
            return (kind.ToString(), key, check, file, elsewhere);
        }).ToList();
        RegistrationState linkState = links ? MoneroLinkRegistration.Status(exe, app.BrowserPaths, app.UserRegistry) : RegistrationState.Unsupported;
        bool overridden = linkState == RegistrationState.Registered && MoneroLinkRegistration.WindowsUserChoiceOverrides(app.UserRegistry);
        FingerprintMatch ownFile = own is not null && (links || connected.Length > 0) ? FileAt(exe) : FingerprintMatch.Same;
        return new RegistrationReport(browsers, linkState, overridden, own is not null, ownFile);
    }

    private void IntegrityNotice(string text, bool warning)
    {
        if (_integrityShown.Add(text))
        {
            ShowNotice(text, warning, offersSettings: true);
        }
    }

    /// <summary>Returns whether the program file behind a connection that still names this app has changed:
    /// replaced (different bytes), or no longer readable although the file of this app could be read at start
    /// (missing, a link). When even the file of the running app could not be read, nothing can be compared
    /// and nothing is reported.</summary>
    internal static bool OwnFileChanged(bool ownKnown, FingerprintMatch file) =>
        file == FingerprintMatch.Different || (ownKnown && file == FingerprintMatch.Unknown);

    /// <summary>Describes in words what a browser connection that points elsewhere now points to: a program
    /// that is gone, another copy of Xrypt, or something else. A manifest changed beyond its program
    /// (another extension let in) is never described as a harmless copy.</summary>
    internal static string Changed(string browser, RegistrationCheck check, FingerprintMatch file = FingerprintMatch.Unknown)
    {
        const string StandIn = "If that was not you, a different program may be trying to pose as Xrypt. Review it in Settings.";
        if (check.Target is not { } target)
        {
            return check.Altered
                ? $"Your {browser} connection still points to this Xrypt, but something outside the app changed it (for example, another extension is allowed). "
                  + $"If that was not you, another extension may be able to reach Xrypt. Connect {browser} again in Settings to restore it."
                : $"Your {browser} connection to Xrypt was changed and does not point to Xrypt anymore. {StandIn}";
        }

        string shown = ForeignText.ShowPath(target, 120);
        if (BinaryIdentity.LocalPath(target) is { } local && !File.Exists(local))
        {
            return $"Your {browser} connection points to a program that is gone ({shown}). Connect it again in Settings, so nothing placed there later can answer instead of Xrypt.";
        }

        if (check.Altered)
        {
            return $"Your {browser} connection to Xrypt was changed: it points to {shown} now, with settings Xrypt never writes. {StandIn}";
        }

        if (file == FingerprintMatch.Same)
        {
            return $"Your {browser} connection points to another copy of Xrypt now ({shown}), identical byte for byte to this one. If you do not use that copy, review it in Settings.";
        }

        return string.Equals(Path.GetFileName(target), Path.GetFileName(AppServices.ExecutablePath), StringComparison.OrdinalIgnoreCase)
            ? $"Your {browser} connection points to another copy of Xrypt now ({shown}){(file == FingerprintMatch.Different ? ", and it is not the same program as this one" : string.Empty)}. If you do not use that copy, review it in Settings: a different program may be trying to pose as Xrypt."
            : $"Your {browser} connection to Xrypt points to another program now ({shown}). {StandIn}";
    }

    /// <summary>Reports that the channel for the browser and links could not be opened because its name
    /// was taken.</summary>
    internal void CompanionNameTaken() =>
        ShowNotice("A different program holds the Xrypt channel for the browser and monero: links, so both stay off until Xrypt restarts. " +
                   "If no other copy of Xrypt is running, something on this computer may be trying to pose as it.", warning: true);

    /// <summary>Reports that the channel cannot be created on this system (Linux, macOS: the data folder path is too
    /// long for a socket).</summary>
    internal void CompanionUnavailable() =>
        ShowNotice("The Browser link and monero: links are off: on this system the path to the Xrypt data folder is too long for their channel.", warning: false);

    /// <summary>Reports that the process that holds the channel under Enhanced Security on Linux ended. It cannot be
    /// started again in this run (CompanionRelay).</summary>
    internal void CompanionRelayStopped() =>
        ShowNotice("The Browser link and monero: links stopped working. Restart Xrypt to use them again.", warning: true);

    /// <summary>Handles window activation (brought forward, uncovered, clicked into): every button guarding against a
    /// click timed with such a moment restarts its hold, as when it first appeared. A click that raised the window
    /// cannot land on Share address, the allow button, Open it or Send now.</summary>
    internal void WindowActivated()
    {
        if (HasReceiveAsk)
        {
            ReceiveAskHold.Start();
        }

        if (HasPairAsk)
        {
            PairAskHold.Start();
        }

        if (HasHeldRequest)
        {
            HeldOpenHold.Start();
        }

        _profile?.Active?.WindowActivated();
    }

    /// <summary>Reports that the system would not report locks and sleep, so "Lock when the system locks or
    /// goes to sleep" cannot work here (Settings shows it as unavailable).</summary>
    internal void SystemLockUnavailable(string problem) => ShowNotice(problem, warning: true, offersSettings: true);

    /// <summary>Reports at start that the settings file could not be read, so the defaults were
    /// used.</summary>
    internal void SettingsWereDamaged() =>
        ShowNotice((AppSettings.RecoveredDescription.Length > 0 ? AppSettings.RecoveredDescription : "The Xrypt settings file could not be read.") + " No node is contacted until you open Settings, review them (Tor or proxy, the programs to run, " +
                   "Enhanced Security) and save.", warning: true, offersSettings: true);

    // ------------------------------------------------------------------ Enhanced Security

    /// <summary>Gets or sets what switches the window protections on or off (set by the app, since the window
    /// is its concern).</summary>
    internal Action<bool>? ApplyEnhancedSecurity { get; set; }

    /// <summary>Gets or sets what switching it on achieved on this computer (set by the app, read for the
    /// notice).</summary>
    internal Func<string?>? EnhancedSecurityShortfall { get; set; }

    /// <summary>Gets or sets whether the setting is applied only as the program starts (set by the app: Linux). Nothing
    /// about input changes there, so no click has to confirm it.</summary>
    internal bool EnhancedSecurityNeedsRestart { get; set; }

    /// <summary>Gets or sets whether the window protections are on right now (set by the app each
    /// time it applies them); the shell draws a green border around the window while they
    /// are.</summary>
    [ObservableProperty] private bool _enhancedSecurityActive;

    /// <summary>Gets whether it was just switched on. Until the user presses Leave it on (which only a real
    /// mouse, touchpad or key press can do now) it can still switch itself back off, and it is not trusted at the
    /// next start.</summary>
    [ObservableProperty] private bool _confirmingEnhancedSecurity;

    [ObservableProperty] private string _enhancedSecurityCountdown = string.Empty;

    internal const int EnhancedSecurityConfirmSeconds = 20;

    private DispatcherTimer? _enhancedTimer;
    private int _enhancedSecondsLeft;

    internal void OnEnhancedSecurityChanged(bool on)
    {
        if (on)
        {
            RemoveEnhancedOffNotices(); // a notice that it is off would contradict the countdown
            if (EnhancedSecurityNeedsRestart)
            {
                AppServices.Instance.Settings.EnhancedSecurityConfirmed = true;
                TrySaveSettings();
                if (ProcessHardening.Enabled) // on since the start, turned off and on again
                {
                    ApplyEnhancedSecurity?.Invoke(true);
                }
                else
                {
                    ShowNotice(OnAfterRestartNotice, warning: false);
                }

                return;
            }

            ApplyEnhancedSecurity?.Invoke(true);
            _enhancedSecondsLeft = EnhancedSecurityConfirmSeconds;
            UpdateEnhancedCountdown();
            ConfirmingEnhancedSecurity = true;
            _enhancedTimer?.Stop();
            _enhancedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _enhancedTimer.Tick += (_, _) =>
            {
                if (--_enhancedSecondsLeft > 0)
                {
                    UpdateEnhancedCountdown();
                    return;
                }

                // Nothing got through, so the filter may not recognize the devices of this computer.
                // The guard steps aside so that the user can still click.
                _enhancedTimer?.Stop();
                ConfirmingEnhancedSecurity = false;
                ApplyEnhancedSecurity?.Invoke(false);
                AppServices.Instance.Settings.EnhancedSecurity = false;
                AppServices.Instance.Settings.EnhancedSecurityConfirmed = false;
                TrySaveSettings();
                if (Current is SettingsViewModel open)
                {
                    open.EnhancedSecurityTurnedOff(); // the open Settings screen shows it off as well
                }

                ShowNotice(TurnedOffAgainNotice, warning: true, offersSettings: true);
            };
            _enhancedTimer.Start();
        }
        else
        {
            _enhancedTimer?.Stop();
            ConfirmingEnhancedSecurity = false;
            ApplyEnhancedSecurity?.Invoke(false);
            RemoveNotice(IgnoringInputNotice);
            RemoveNotice(OnAfterRestartNotice);
            ShowNotice(ProcessHardening.Enabled ? OffHardenedNotice : OffNotice, warning: false);
        }
    }

    internal const string OnAfterRestartNotice = "Enhanced Security is saved. Restart Xrypt to turn it on. Until then other programs can still read its memory.";

    private const string TurnedOffAgainNotice =
        "Enhanced Security was turned off again because Xrypt did not receive your click while it was on. " +
        "Try again with the mouse, touchpad or keyboard you usually use, or keep it off on this computer.";

    private const string OffHardenedNotice = "Enhanced Security is off. The memory protection it switched on lasts until Xrypt restarts.";

    private const string OffNotice = "Enhanced Security is off.";

    private const string NotConfirmedNotice =
        "Enhanced Security is off: it was switched on last time, but Xrypt closed before you pressed Leave it on. Switch it on again in Settings if you want it.";

    /// <summary>Removes every notice that says Enhanced Security is off, shown or queued.</summary>
    private void RemoveEnhancedOffNotices()
    {
        RemoveNotice(NotConfirmedNotice);
        RemoveNotice(OffFromCommandLineNotice);
        RemoveNotice(TurnedOffAgainNotice);
        RemoveNotice(OffHardenedNotice);
        RemoveNotice(OffNotice);
    }

    private void UpdateEnhancedCountdown() =>
        EnhancedSecurityCountdown = $"Enhanced Security is on. Press Leave it on within {_enhancedSecondsLeft} s to confirm that Xrypt still receives your clicks, or it switches itself off.";

    [RelayCommand]
    private void KeepEnhancedSecurity()
    {
        _enhancedTimer?.Stop();
        ConfirmingEnhancedSecurity = false;
        AppServices.Instance.Settings.EnhancedSecurityConfirmed = true; // from now on it starts with the app
        TrySaveSettings();
        string? shortfall = EnhancedSecurityShortfall?.Invoke();
        ShowNotice(shortfall is not null
                ? ShortfallNoticeStart + shortfall
                : "Enhanced Security is on. Screenshots and screen sharing no longer capture Xrypt, and only your own keyboard, mouse or touchscreen can use its buttons. " +
                  "Restart Xrypt so its menus and lists are protected as well.",
            warning: shortfall is not null);
    }

    internal const string ShortfallNoticeStart = "Enhanced Security is on, but some of it does not work on this computer: ";

    /// <summary>Reports, at a start with Enhanced Security already confirmed, what Windows refused this time, so the
    /// green border never stands for protection that is missing. Nothing is shown when everything worked.</summary>
    internal void EnhancedSecurityStarted()
    {
        if (EnhancedSecurityShortfall?.Invoke() is { } shortfall)
        {
            ShowNotice(ShortfallNoticeStart + shortfall, warning: true);
        }
    }

    internal const string BackendUnprotectedNotice =
        "Enhanced Security could not protect the memory of the wallet backend, so other programs may still read it. Details are in the log.";

    /// <summary>Reports that a wallet backend's memory could not be protected. It is only known once a backend
    /// starts, after unlock, so it cannot be part of the report at start or at Leave it on.</summary>
    internal void EnhancedSecurityBackendUnprotected() => ShowNotice(BackendUnprotectedNotice, warning: true);

    /// <summary>Reports at start that Enhanced Security was switched on last time but never
    /// confirmed (the app closed during the countdown), so it was left off.</summary>
    internal void EnhancedSecurityNotConfirmed() =>
        ShowNotice(NotConfirmedNotice, warning: true, offersSettings: true);

    internal const string OffFromCommandLineNotice =
        "Enhanced Security was turned off from the command line (--no-enhanced-security). Turn it on again in Settings if you want it.";

    /// <summary>Reports that this run was started with --no-enhanced-security: it is off now, and how to switch it back
    /// on.</summary>
    internal void EnhancedSecurityOffFromCommandLine() => ShowNotice(OffFromCommandLineNotice, warning: true, offersSettings: true);

    /// <summary>Reports that Enhanced Security dropped several key presses or clicks and none has come
    /// from a device since it was switched on; the first one that does removes the notice.</summary>
    internal const string IgnoringInputNotice =
        "Xrypt ignores input that does not come from a device. If your own keyboard and mouse stop working, close Xrypt from the taskbar and start it with --no-enhanced-security.";

    internal void EnhancedInputIgnored() => ShowNotice(IgnoringInputNotice, warning: true);

    internal void EnhancedInputConfirmed() => RemoveNotice(IgnoringInputNotice);

    internal const string TextIgnoredNotice =
        "Enhanced Security blocked text that a different program tried to type into Xrypt. If that was you (an input method or a remote-control tool), Enhanced Security can be turned off in Settings.";

    /// <summary>Reports that Enhanced Security refused text another program placed in a field (once per
    /// activation).</summary>
    internal void EnhancedTextIgnored() => ShowNotice(TextIgnoredNotice, warning: true, offersSettings: true);

    private static void TrySaveSettings()
    {
        try
        {
            AppServices.Instance.SaveSettings();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Error("Saving settings failed", ex);
        }
    }
}
