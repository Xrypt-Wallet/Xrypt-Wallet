using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>A wallet as listed in the switcher.</summary>
public sealed partial class WalletChoice : ObservableObject
{
    private WalletCredentials _wallet;
    private bool _onLocalTestChain;
    private readonly bool _secure;

    public WalletChoice(WalletCredentials wallet, bool secure = false)
    {
        Id = wallet.Id;
        _wallet = wallet;
        _secure = secure;
        Refresh(wallet);
    }

    public string Id { get; }

    [ObservableProperty] private string _name = string.Empty;

    /// <summary>Gets the subtitle, such as "Mainnet", "Stagenet · watch-only" or
    /// "Regtest".</summary>
    [ObservableProperty] private string _subtitle = string.Empty;

    public void Refresh(WalletCredentials wallet)
    {
        _wallet = wallet;
        Name = wallet.Name;
        UpdateSubtitle();
    }

    /// <summary>Records that the wallet syncs from a private test chain on this computer, so the
    /// entry says so, as its badge does, instead of "Mainnet" (regtest uses mainnet-format
    /// addresses).</summary>
    internal void SetLocalTestChain(bool value)
    {
        _onLocalTestChain = value;
        UpdateSubtitle();
    }

    private void UpdateSubtitle()
    {
        string kind = _secure ? " · secure, for this session" : _wallet.Kind switch
        {
            WalletKind.ViewOnly => " · watch-only",
            WalletKind.Keys => " · from keys",
            _ => string.Empty,
        };
        string network = _onLocalTestChain ? "Regtest" : _wallet.Network.ToString();
        Subtitle = network + kind;
        BarSubtitle = !_secure && _wallet.Kind == WalletKind.ViewOnly ? network : Subtitle;
    }

    /// <summary>Gets the subtitle under the name in the wallet bar. It leaves out "watch-only", which the bar shows
    /// as a badge, so a narrow bar does not cut it short.</summary>
    [ObservableProperty] private string _barSubtitle = string.Empty;

    public override string ToString() => Name;
}

/// <summary>A saved recipient as the Contacts tab and the Send picker show it.</summary>
public sealed partial class ContactRow : ObservableObject
{
    public ContactRow(Contact contact) => Model = contact;

    public Contact Model { get; }

    public string Id => Model.Id;

    public string Name => Model.Name;

    public string Address => Model.Address;

    public string Note => Model.Note;

    public string ShortAddress => Model.Address.Length > 20 ? Model.Address[..8] + "…" + Model.Address[^8..] : Model.Address;

    public bool HasNote => Model.Note.Length > 0;

    /// <summary>Gets the avatar initials, the first letter of each of the first two words of the
    /// name.</summary>
    public string Initials => ContactAvatar.Initials(Model.Name);

    /// <summary>Gets the avatar hue in degrees, derived from the contact ID so it survives a rename.</summary>
    public double Hue => ContactAvatar.Hue(Model.Id);

    internal void Changed()
    {
        OnPropertyChanged(nameof(Initials));
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(Address));
        OnPropertyChanged(nameof(Note));
        OnPropertyChanged(nameof(ShortAddress));
        OnPropertyChanged(nameof(HasNote));
    }

    public override string ToString() => Name;
}

/// <summary>Holds everything one password opened, an open <see cref="OpenVault"/> with its wallets and
/// contacts. Each wallet the user opens gets its own <see cref="WalletViewModel"/> and backend,
/// which keep running until the vault locks, so switching back is instant (only the wallet shown at
/// unlock starts immediately). Changes are written back through the session. The idle lock lives
/// here and locks the whole vault, whichever wallet is shown.
///
/// Nothing here knows, or could know, whether this is the real profile or the decoy.</summary>
public sealed partial class ProfileViewModel : ViewModelBase, IAsyncDisposable
{
    private readonly OpenVault? _session;
    private readonly Dictionary<string, WalletViewModel> _open = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationToken _lockToken;
    private readonly SemaphoreSlim _saveGate = new(1, 1);

    /// <summary>Counts passwords asked again while this profile is open (seed, removal, Settings, password change).
    /// They are slowed down like those of the lock screen but never trigger a destroy, and the count disappears with
    /// the profile at the lock.</summary>
    private readonly AttemptLimiter _passwordGuard = AppServices.Instance.AttemptLimiter.CreateSessionGuard();
    private Task? _lockLoop;
    private bool _disposed;
    private bool _lockRequested;
    private bool _switching;
    private readonly IdleWatch _idle = new(SteadyClock.Now(), DateTime.UtcNow);

    /// <summary>Gets or sets the monotonic time the idle lock is measured with (<see cref="SteadyClock"/>); a check can
    /// supply its own.</summary>
    internal Func<long> Clock { get; set; } = SteadyClock.Now;

    public ProfileViewModel(OpenVault session)
        : this(session.Profile, session)
    {
        _lockLoop = AutoLockLoopAsync(_cts.Token);
        AppServices.Instance.Tor.PortTaken += OnTorPortTaken;
    }

    /// <summary>Handles another account on this computer taking a built-in Tor port while no tor held it. A
    /// wallet backend started through Tor would then send its node traffic to a proxy that is not Tor, so the
    /// profile locks, which stops every backend; the next unlock starts them through Tor again once it
    /// runs.</summary>
    private void OnTorPortTaken()
    {
        if (_disposed || !_open.Values.Any(vm => vm.SendsThroughTor))
        {
            return;
        }

        Log.Warn("Locked: another account on this computer took a port of the built-in Tor that a wallet sends through.");
        _ = LockAsync();
    }

    private ProfileViewModel(WalletProfile profile, OpenVault? session)
    {
        _session = session;
        _lockToken = _cts.Token;
        Profile = profile;
        foreach (WalletCredentials w in profile.Wallets)
        {
            Wallets.Add(new WalletChoice(w));
        }

        foreach (Contact c in profile.Contacts.OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            Contacts.Add(new ContactRow(c));
        }

        HasContacts = Contacts.Count > 0;
    }

    /// <summary>Creates a profile without a vault behind it, for UI snapshots and tests only (saves do
    /// nothing).</summary>
    internal static ProfileViewModel ForPreview(WalletProfile profile) =>
        new(profile, session: null);

    public WalletProfile Profile { get; }

    /// <summary>Gets the wallets listed in the switcher.</summary>
    public ObservableCollection<WalletChoice> Wallets { get; } = new();

    public ObservableCollection<ContactRow> Contacts { get; } = new();

    [ObservableProperty] private bool _hasContacts;

    /// <summary>Gets the wallet on screen.</summary>
    [ObservableProperty] private WalletViewModel? _active;

    /// <summary>Gets or sets the switcher selection; selecting an entry opens it.</summary>
    [ObservableProperty] private WalletChoice? _selectedWallet;

    public bool HasSeveralWallets => Wallets.Count > 1;

    partial void OnSelectedWalletChanged(WalletChoice? value)
    {
        if (value is not null && !_switching)
        {
            Switch(value.Id);
        }
    }

    /// <summary>Raised when another wallet comes on screen.</summary>
    public event Action<WalletViewModel>? ActiveChanged;

    /// <summary>Raised once when a lock begins, carrying the remaining work (backends stopping, the
    /// last save, the session closing). The shell removes the wallets from the screen at once and
    /// opens the vault again only after that task has finished.</summary>
    public event Action<Task>? Locking;

    public event Action? SettingsRequested;

    /// <summary>Occurs when the user asks to add a wallet, so that the shell can show that screen.</summary>
    public event Action? AddWalletRequested;

    internal void RequestSettings() => SettingsRequested?.Invoke();

    [RelayCommand]
    private void AddWallet() => AddWalletRequested?.Invoke();

    // ------------------------------------------------------------------ wallets

    /// <summary>Opens the wallet used last, or the first one.</summary>
    public WalletViewModel Start()
    {
        WalletCredentials first = Profile.ActiveWallet ?? throw new InvalidOperationException("The vault contains no wallet.");
        Switch(first.Id);
        if (_session is { IsRestoredFromCopy: true })
        {
            SessionNotice?.Invoke(RestoredFromCopyNotice);
        }

        return Active!;
    }

    /// <summary>The notice after the lock screen restored the vault from its copy. It is the same for every password and every
    /// vault, so it does not say whether a file was kept: a missing vault leaves none, and neither does a wipe.</summary>
    internal const string RestoredFromCopyNotice =
        "Your vault was restored from its copy. If a damaged file was replaced, it can still lie beside the vault under a dated name, " +
        "and someone who finds both files can see which parts of the vault changed since. " +
        "Settings, Vault & backup can delete such a file.";

    /// <summary>Brings a wallet on screen, starting its backend the first time.</summary>
    public void Switch(string id)
    {
        if (_disposed || Active?.WalletId == id)
        {
            return;
        }

        bool sessionOnly = _sessionOnly.ContainsKey(id);
        WalletCredentials? wallet = Profile.Wallets.FirstOrDefault(w => w.Id == id) ?? _sessionOnly.GetValueOrDefault(id);
        if (wallet is null)
        {
            return;
        }

        if (!_open.TryGetValue(id, out WalletViewModel? vm))
        {
            if (sessionOnly)
            {
                return; // a secure wallet opens only with its passphrase (OpenSessionWallet)
            }

            vm = _session is null ? WalletViewModel.ForPreview(this, wallet) : new WalletViewModel(this, wallet);
            _open[id] = vm;
        }

        WalletViewModel? previous = Active;
        Active = vm;
        previous?.OnBackground();
        vm.OnForeground();

        _switching = true;
        SelectedWallet = Wallets.FirstOrDefault(c => c.Id == id);
        _switching = false;

        if (!sessionOnly && Profile.ActiveWalletId != id)
        {
            Profile.ActiveWalletId = id; // opens first next time
            _ = SaveAsync();
        }

        ActiveChanged?.Invoke(vm);
    }

    // ------------------------------------------------------------------ secure wallets (this session only)

    /// <summary>The secure wallets open in this session. They appear in the switcher and in <see cref="_open"/> while
    /// open, never in <see cref="Profile"/>, so no save carries anything about them and nothing of them outlives the
    /// session.</summary>
    private readonly Dictionary<string, WalletCredentials> _sessionOnly = new(StringComparer.Ordinal);

    /// <summary>Raised when the user asks for a secure wallet (Add wallet, or Manage); the shell shows that
    /// screen.</summary>
    public event Action? SecureWalletRequested;

    internal void RequestSecureWallet() => SecureWalletRequested?.Invoke();

    /// <summary>Gets a notice the shell shows across the top (removed at the lock, like every notice of a
    /// profile).</summary>
    public event Action<string>? SessionNotice;

    /// <summary>Gets the wallet whose seed a secure wallet is derived from: the one on screen, or, while a secure
    /// wallet is on screen, the last stored wallet that was (the one the vault opens first).</summary>
    internal WalletCredentials? SecureBase() =>
        Active is { } active && Profile.Wallets.FirstOrDefault(w => w.Id == active.WalletId) is { } stored ? stored : Profile.ActiveWallet;

    /// <summary>Returns the name of the secure wallet open in this session with this main address, if
    /// any.</summary>
    internal string? SessionWalletWithAddress(string address) =>
        _sessionOnly.Values.FirstOrDefault(w => string.Equals(w.Address, address, StringComparison.Ordinal))?.Name;

    internal bool IsSessionOnly(string walletId) => _sessionOnly.ContainsKey(walletId);

    /// <summary>Opens a secure wallet for this session and brings it on screen. It joins the switcher (as "secure,
    /// for this session") and the wallets the lock stops, and nothing else. The vault is not written, the wallet
    /// that opens first next time does not change, and <paramref name="secure"/> (what the user typed) goes with the
    /// wallet screen, which passes it to wallet-rpc once and zeroes it.</summary>
    internal void OpenSessionWallet(WalletCredentials wallet, SecureWalletSession secure, bool? startBackend = null)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        ArgumentNullException.ThrowIfNull(secure);
        if (_disposed || _open.ContainsKey(wallet.Id) || Profile.Wallets.Exists(w => w.Id == wallet.Id))
        {
            secure.Dispose();
            return;
        }

        // It came with the text of the wallet it was made from. With one of its own, each is overwritten when its wallet goes,
        // whichever goes first, and the text that a save writes never is.
        wallet.Mnemonic = new string(wallet.Mnemonic.AsSpan());
        _sessionOnly[wallet.Id] = wallet;
        _open[wallet.Id] = WalletViewModel.ForSecure(this, wallet, secure, startBackend: startBackend ?? _session is not null); // no backend, for previews and checks
        Wallets.Add(new WalletChoice(wallet, secure: true));
        OnPropertyChanged(nameof(HasSeveralWallets));
        Switch(wallet.Id);
        SessionNotice?.Invoke(SecureOpenNotice(wallet.Name));
    }

    /// <summary>Returns the notice shown while a secure wallet is open; it is withdrawn when that wallet
    /// closes.</summary>
    internal static string SecureOpenNotice(string name) =>
        $"To close “{name}”, open Manage or lock the vault.";

    /// <summary>Raised with the text of a notice of this profile that no longer applies.</summary>
    public event Action<string>? SessionNoticeWithdrawn;

    /// <summary>Closes a secure wallet. The stored wallet the vault opens first returns to the screen (so no save is
    /// needed), its files go to the folder the user picked (when there is one), its backend stops and its session
    /// folder is shredded. Nothing of it remains in the switcher.</summary>
    internal async Task CloseSessionWalletAsync(string walletId)
    {
        if (_disposed || !_sessionOnly.Remove(walletId, out WalletCredentials? wallet))
        {
            return;
        }

        _leaving.Add(wallet);

        if (Active?.WalletId == walletId && (Profile.ActiveWallet ?? Profile.Wallets.FirstOrDefault()) is { } stored)
        {
            Switch(stored.Id); // already the vault choice, so nothing to save
        }

        if (Wallets.FirstOrDefault(c => c.Id == walletId) is { } choice)
        {
            Wallets.Remove(choice);
        }

        OnPropertyChanged(nameof(HasSeveralWallets));
        if (_open.Remove(walletId, out WalletViewModel? vm))
        {
            await WaitForBroadcastsAsync([vm], BroadcastWait); // as in a lock, a payment being broadcast settles before its backend stops
            string? problem = await vm.KeepSecureFilesAsync();
            vm.ForgoSecureFiles(); // reported here when it failed, not retried, and not mistaken for a lock failure
            await vm.DisposeAsync(); // stops its backend and shreds its session folder
            SessionNoticeWithdrawn?.Invoke(SecureOpenNotice(wallet.Name));
            SessionNotice?.Invoke(problem ?? $"Secure wallet “{wallet.Name}” is now closed.");
        }

        wallet.WipeSecrets();
        _leaving.Remove(wallet);
        ReleaseFreedMemory();
    }

    /// <summary>The secure wallets that are being closed and the stored ones that are being removed. A payment on its way or a slow
    /// drive can hold either up, and a lock or a sleep that comes meanwhile does not wait for it.</summary>
    private readonly List<WalletCredentials> _leaving = [];

    /// <summary>Overwrites the secrets of the wallets the vault does not hold, which the session does not reach as it closes: the
    /// secure ones, and those on their way out. No save holds them. Call it once the backends of the open ones have
    /// ended.</summary>
    private void WipeWalletsOutsideTheVault()
    {
        foreach (WalletCredentials wallet in _sessionOnly.Values.Concat(_leaving))
        {
            wallet.WipeSecrets(Profile.Wallets);
        }
    }

    /// <summary>Gets what failed for a secure wallet while this profile locked (its files were not written to its
    /// folder). Kept in memory for the shell, which reports it the next time this same profile is unlocked, never on
    /// the lock screen and never to the profile of the other password.</summary>
    private readonly List<string> _lockProblems = new();

    internal void NoteLockProblem(string problem)
    {
        lock (_lockProblems)
        {
            _lockProblems.Add(problem);
        }
    }

    internal string[] LockProblems
    {
        get
        {
            lock (_lockProblems)
            {
                return _lockProblems.ToArray();
            }
        }
    }

    /// <summary>Gets how many saves were requested since this profile opened (for the
    /// checks).</summary>
    internal long SaveCountForCheck => Interlocked.Read(ref _saveTickets);

    /// <summary>Adds a wallet to this profile, saves it and switches to it. Returns an error
    /// message, and adds nothing, when the vault could not be written.</summary>
    public async Task<string?> AddAsync(WalletCredentials wallet)
    {
        ArgumentNullException.ThrowIfNull(wallet);
        Profile.Wallets.Add(wallet);
        string? error = await SaveAsync();
        if (error is not null)
        {
            Profile.Wallets.Remove(wallet);
            return error;
        }

        Wallets.Add(new WalletChoice(wallet));
        OnPropertyChanged(nameof(HasSeveralWallets));
        Switch(wallet.Id);
        return null;
    }

    /// <summary>Renames a wallet. Returns an error message, or null.</summary>
    public async Task<string?> RenameAsync(string id, string name)
    {
        string trimmed = (name ?? string.Empty).Trim();
        if (trimmed.Length is 0 or > MaxNameLength)
        {
            return $"Wallet names have 1 to {MaxNameLength} characters.";
        }

        WalletCredentials? wallet = Profile.Wallets.FirstOrDefault(w => w.Id == id);
        if (wallet is null)
        {
            return "This vault does not hold that wallet anymore.";
        }

        string before = wallet.Name;
        wallet.Name = trimmed;
        string? error = await SaveAsync();
        if (error is not null)
        {
            wallet.Name = before;
            return error;
        }

        Wallets.FirstOrDefault(c => c.Id == id)?.Refresh(wallet);
        _open.GetValueOrDefault(id)?.OnRenamed();
        return null;
    }

    public const int MaxNameLength = 40;

    /// <summary>Counts a wallet screen without a backend as open in this profile (UI checks
    /// only).</summary>
    internal void OpenForPreview(WalletViewModel vm) => _open[vm.WalletId] = vm;

    /// <summary>Returns whether the wallet was opened in this session, with its backend started (for
    /// tests).</summary>
    internal bool IsOpen(string id) => _open.ContainsKey(id);

    /// <summary>Updates the switcher entry once a wallet has found out where it syncs
    /// from.</summary>
    internal void NoteLocalTestChain(string walletId, bool onLocalTestChain) =>
        Wallets.FirstOrDefault(c => c.Id == walletId)?.SetLocalTestChain(onLocalTestChain);

    /// <summary>Stores the main address a wallet reported after opening (a seed wallet does not
    /// know it earlier), so adding the same wallet again from its keys or as watch-only is
    /// recognized in later sessions too, before this wallet is opened.</summary>
    internal async Task NoteAddressAsync(string walletId, string address)
    {
        WalletCredentials? wallet = Profile.Wallets.FirstOrDefault(w => w.Id == walletId);
        if (wallet is null || wallet.Address.Length > 0 || address.Length == 0)
        {
            return;
        }

        wallet.Address = address;
        if (await SaveAsync() is not null)
        {
            // Not recorded this time; it is learned again at the next opening. If kept, it would ride
            // along on every later save, and in a full vault each of those would fail.
            wallet.Address = string.Empty;
        }
    }

    /// <summary>Gets whether the vault is locked or locking, which makes work started from this profile
    /// pointless.</summary>
    internal bool IsLocked => _disposed;

    /// <summary>Hides or shows amounts in every open wallet (one setting, kept for next time).</summary>
    internal void SetHideBalances(bool hide)
    {
        foreach (WalletViewModel vm in _open.Values)
        {
            vm.HideBalances = hide;
        }

        try
        {
            AppServices.Instance.Settings.HideBalances = hide;
            AppServices.Instance.SaveSettings();
        }
        catch
        {
            // Saving the preference may fail without consequence; the toggle has already applied.
        }
    }

    /// <summary>Runs work that starts its own monero-wallet-rpc (a seed being generated, an import
    /// being checked). Locking cancels it and waits for its backend to stop, as does <paramref
    /// name="cancel"/> (the screen that started it closing).</summary>
    internal Task<T> RunWithBackendAsync<T>(Func<CancellationToken, Task<T>> work, CancellationToken cancel = default) =>
        AppServices.Instance.ScratchBackends.RunAsync(async ct =>
        {
            using var either = CancellationTokenSource.CreateLinkedTokenSource(ct, cancel);
            return await work(either.Token);
        }, _lockToken);

    /// <summary>Returns the name of the wallet in this profile with this main address, if any.
    /// Key-restored wallets store their address; a seed wallet knows it once it has been
    /// opened.</summary>
    internal string? NameOfWalletWithAddress(string address)
    {
        foreach (WalletCredentials w in Profile.Wallets)
        {
            bool same = string.Equals(w.Address, address, StringComparison.Ordinal)
                || (_open.TryGetValue(w.Id, out WalletViewModel? vm) && string.Equals(vm.PrimaryAddress, address, StringComparison.Ordinal));
            if (same)
            {
                return w.Name;
            }
        }

        return null;
    }

    /// <summary>Removes a wallet from the vault after checking the vault password (the seed is lost for
    /// good unless the user has a backup). The last wallet cannot be removed. Returns an error message, or
    /// null.</summary>
    public async Task<string?> RemoveAsync(string id, char[] password)
    {
        try
        {
            if (Profile.Wallets.Count <= 1)
            {
                return "The vault has no other wallet, so this one cannot be removed.";
            }

            if (IsRelaying(id))
            {
                return SendingWhileRemoving;
            }

            if (await WrongPasswords.ProblemAsync(() => CheckPasswordAsync(password)) is { } problem)
            {
                return problem;
            }

            // The check took a moment, so look again. Another removal may have made this one the
            // last, and a vault without wallets cannot be opened.
            WalletCredentials? wallet = Profile.Wallets.FirstOrDefault(w => w.Id == id);
            if (_disposed || wallet is null)
            {
                return _disposed ? "The vault locked before the wallet was removed." : null;
            }

            if (Profile.Wallets.Count <= 1)
            {
                return "The vault has no other wallet, so this one cannot be removed.";
            }

            if (IsRelaying(id))
            {
                return SendingWhileRemoving; // a payment started while the password was being checked
            }

            int index = Profile.Wallets.IndexOf(wallet);
            Profile.Wallets.Remove(wallet);
            _leaving.Add(wallet);
            string? error = await SaveAsync();
            if (error is not null)
            {
                _leaving.Remove(wallet);
                Profile.Wallets.Insert(index, wallet);
                return error;
            }

            // Removed from the switcher at once rather than after its backend stops (seconds), because in the
            // meantime it could be picked and would open a wallet the vault no longer holds.
            WalletChoice? choice = Wallets.FirstOrDefault(c => c.Id == id);
            if (choice is not null)
            {
                Wallets.Remove(choice);
            }

            OnPropertyChanged(nameof(HasSeveralWallets));
            if (Active?.WalletId == id)
            {
                Switch(Profile.Wallets[0].Id);
            }

            if (_open.Remove(id, out WalletViewModel? vm))
            {
                await vm.DisposeAsync(); // stops its backend and shreds its session folder
            }

            await DropFromSyncAsync(); // its stored history goes now, not at some later lock
            wallet.WipeSecrets(Profile.Wallets); // its backend has ended
            _leaving.Remove(wallet);
            return null;
        }
        finally
        {
            Array.Clear(password);
        }
    }

    internal const string SendingWhileRemoving =
        "This wallet is sending a payment. Remove it after the payment has left.";

    /// <summary>Returns whether the wallet is handing a payment to its node (one confirmed here, or a request from the
    /// browser). Removing it now would stop its backend during the broadcast and leave the outcome
    /// unrecorded.</summary>
    private bool IsRelaying(string id) => _open.TryGetValue(id, out WalletViewModel? vm) && vm.Relaying;

    /// <summary>Gets or sets the result of a password check on a screen without a vault (for the checks; null means no
    /// password is right).</summary>
    internal Func<char[], bool>? PasswordCheckForCheck { get; set; }

    /// <summary>Returns whether <paramref name="password"/> is the password of this profile; wrong ones are counted and
    /// slowed down (see <see cref="_passwordGuard"/>). Argon2 runs off the UI thread, and the password is
    /// zeroed.</summary>
    public async Task<PasswordCheck> CheckPasswordAsync(char[] password)
    {
        if (_session is null)
        {
            bool right = PasswordCheckForCheck?.Invoke(password) == true;
            Array.Clear(password);
            return new PasswordCheck(right ? CheckVerdict.Right : CheckVerdict.Wrong, TimeSpan.Zero);
        }

        return await Task.Run(() =>
        {
            using var pw = PinnedSecret.FromPassword(password);
            return _passwordGuard.Check(pw, _session.CheckPassword);
        });
    }

    /// <summary>Changes the password of this profile only (see OpenVault). A wrong current password is counted in the
    /// same way as by <see cref="CheckPasswordAsync"/>.</summary>
    public async Task<PasswordCheck> ChangePasswordAsync(char[] current, char[] next)
    {
        try
        {
            if (_session is null)
            {
                return new PasswordCheck(CheckVerdict.Wrong, TimeSpan.Zero);
            }

            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(ProfileViewModel));
            }

            await _saveGate.WaitAsync();
            try
            {
                if (_disposed)
                {
                    throw new ObjectDisposedException(nameof(ProfileViewModel));
                }

                // The profile is serialized here, on the UI thread that changes it; key derivation and writing
                // run in the background.
                using var cur = PinnedSecret.FromPassword(current);
                using var nxt = PinnedSecret.FromPassword(next);
                return await _passwordGuard.CheckAsync(cur, c => _session.ChangePasswordAsync(c, nxt));
            }
            finally
            {
                _saveGate.Release();
            }
        }
        finally
        {
            Array.Clear(current);
            Array.Clear(next);
        }
    }

    // ------------------------------------------------------------------ contacts

    /// <summary>Adds or updates a contact. Returns an error message, or null.</summary>
    public async Task<string?> SaveContactAsync(ContactRow? existing, string name, string address, string note)
    {
        string n = (name ?? string.Empty).Trim();
        string a = (address ?? string.Empty).Trim();
        string t = (note ?? string.Empty).Trim();
        if (n.Length is 0 or > 60)
        {
            return "Name the contact (60 characters at most).";
        }

        if (t.Length > 200)
        {
            return "Notes are limited to 200 characters.";
        }

        if (existing is not null && !Profile.Contacts.Contains(existing.Model))
        {
            return "That contact was deleted in the meantime.";
        }

        if (Contacts.Any(c => !ReferenceEquals(c, existing) && string.Equals(c.Address, a, StringComparison.Ordinal)))
        {
            return "That address is saved already as " + Contacts.First(c => string.Equals(c.Address, a, StringComparison.Ordinal)).Name + ".";
        }

        if (existing is null)
        {
            var contact = new Contact { Name = n, Address = a, Note = t };
            Profile.Contacts.Add(contact);
            string? error = await SaveAsync();
            if (error is not null)
            {
                Profile.Contacts.Remove(contact);
                return error;
            }

            InsertSorted(new ContactRow(contact));
            foreach (WalletViewModel vm in _open.Values)
            {
                vm.OnContactNamesChanged();
            }
        }
        else
        {
            (string oldName, string oldAddress, string oldNote) = (existing.Model.Name, existing.Model.Address, existing.Model.Note);
            existing.Model.Name = n;
            existing.Model.Address = a;
            existing.Model.Note = t;
            string? error = await SaveAsync();
            if (error is not null)
            {
                existing.Model.Name = oldName;
                existing.Model.Address = oldAddress;
                existing.Model.Note = oldNote;
                return error;
            }

            existing.Changed();
            Reposition(existing);
            ContactChanged(existing, oldAddress, removed: false);
        }

        HasContacts = Contacts.Count > 0;
        return null;
    }

    public async Task<string?> DeleteContactAsync(ContactRow row)
    {
        int index = Profile.Contacts.IndexOf(row.Model);
        if (index < 0)
        {
            return null;
        }

        Profile.Contacts.RemoveAt(index);
        string? error = await SaveAsync();
        if (error is not null)
        {
            Profile.Contacts.Insert(index, row.Model);
            return error;
        }

        Contacts.Remove(row);
        HasContacts = Contacts.Count > 0;
        ContactChanged(row, row.Address, removed: true);
        return null;
    }

    /// <summary>Notifies every open wallet, not only the one whose Contacts tab made the change, so a
    /// send form paying that contact follows it and names shown for addresses are redrawn.</summary>
    private void ContactChanged(ContactRow row, string oldAddress, bool removed)
    {
        foreach (WalletViewModel vm in _open.Values)
        {
            vm.OnContactChanged(row, oldAddress, removed);
        }
    }

    /// <summary>Returns the saved name for an address, if any.</summary>
    public string? ContactNameFor(string? address) =>
        string.IsNullOrWhiteSpace(address) ? null
            : Contacts.FirstOrDefault(c => string.Equals(c.Address, address.Trim(), StringComparison.Ordinal))?.Name;

    /// <summary>Moves an edited contact to where its name now sorts. It moves only when its
    /// position changes, because moving the selected item makes a picker drop the
    /// selection.</summary>
    private void Reposition(ContactRow row)
    {
        int from = Contacts.IndexOf(row);
        int to = Contacts.Count(c => !ReferenceEquals(c, row)
            && string.Compare(c.Name, row.Name, StringComparison.CurrentCultureIgnoreCase) <= 0);
        if (from >= 0 && from != to)
        {
            Contacts.Move(from, to);
        }
    }

    private void InsertSorted(ContactRow row)
    {
        int i = 0;
        while (i < Contacts.Count && string.Compare(Contacts[i].Name, row.Name, StringComparison.CurrentCultureIgnoreCase) <= 0)
        {
            i++;
        }

        Contacts.Insert(i, row);
    }

    // ------------------------------------------------------------------ vault room

    /// <summary>Returns the bytes the vault slot has left for this profile as it stands, or null without a vault (a
    /// preview) or once locked (the following save reports it).</summary>
    internal int? VaultRoomLeft()
    {
        try
        {
            return _session?.RoomLeft();
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    // ------------------------------------------------------------------ saving

    /// <summary>Writes the profile back to the vault, one write at a time. Each write serializes the
    /// profile on the UI thread (where it changes) when its turn comes, then encrypts and writes it in
    /// the background. Returns null on success, otherwise a message to show.</summary>
    public async Task<string?> SaveAsync()
    {
        long ticket = Interlocked.Increment(ref _saveTickets);
        if (_session is null)
        {
            return null; // preview
        }

        await _saveGate.WaitAsync();
        try
        {
            long asked = Interlocked.Read(ref _saveTickets); // the profile holds the changes of all of them
            await _session.SaveAsync();
            _savedTickets = asked;
            return null;
        }
        catch (VaultFullException ex)
        {
            return ex.Message;
        }
        catch (ObjectDisposedException)
        {
            // Its turn came too late, but the save before it, or the write before sleep, can have carried the change.
            return await IsSavedByAnotherAsync(_session, ticket) ? null : "The vault locked before this change was saved.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // Once per run, because some saves happen once per wallet (opening one records its
            // address) and a line per failure would reveal how many wallets this profile has.
            Log.ErrorOnce("vault-save", "Vault save failed", ex);
            return "The vault could not be saved: " + ex.Message;
        }
        finally
        {
            _saveGate.Release();
        }
    }

    // ------------------------------------------------------------------ idle lock

    [ObservableProperty] private bool _lockImminent;
    [ObservableProperty] private string _lockCountdownText = string.Empty;

    /// <summary>The words a screen reader announces while the countdown runs: changed at a few moments only (the start and
    /// the last seconds), because the text above changes every second and would be read out every second.</summary>
    [ObservableProperty] private string _lockCountdownAnnouncement = string.Empty;

    /// <summary>The seconds at which <see cref="LockCountdownAnnouncement"/> changes, largest first.</summary>
    private static readonly int[] AnnouncedSeconds = [30, 15, 10, 5, 3, 1];

    /// <summary>The announcement last made, in seconds left; larger than any other until the countdown starts.</summary>
    private int _announcedAt = int.MaxValue;

    /// <summary>Called by the window on any user input. It postpones the idle lock, but not one that is already
    /// due.</summary>
    public void NotifyActivity() => _idle.Input(AppServices.Instance.AutoLockMinutes, busy: false, Clock(), DateTime.UtcNow);

    /// <summary>Returns the time left before an idle lock after <paramref name="lockMinutes"/> minutes without
    /// input. A clock set back does not postpone it, and a sleep the monotonic clock missed (Linux, macOS) still
    /// counts.</summary>
    internal TimeSpan LockRemaining(int lockMinutes) => _idle.Remaining(lockMinutes, Clock(), DateTime.UtcNow);

    /// <summary>Handles the Keep it unlocked button on the countdown strip.</summary>
    [RelayCommand]
    private void StayUnlocked()
    {
        NotifyActivity();
        LockImminent = false;
    }

    private async Task AutoLockLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                // Idle lock (0 disables it), with a visible countdown during the last 30 seconds so
                // the wallet never disappears while being read.
                int lockMinutes = AppServices.Instance.AutoLockMinutes;
                if (lockMinutes > 0)
                {
                    long now = Clock();
                    DateTime nowUtc = DateTime.UtcNow;
                    if (_idle.IsDue(lockMinutes, busy: false, now, nowUtc))
                    {
                        Log.Info("Idle lock: locking now.");
                        LockImminent = false;
                        // Started without awaiting, then return: LockAsync disposes this view
                        // model, which awaits this very loop, and a task cannot await its own
                        // completion.
                        _ = LockAsync();
                        return;
                    }

                    LockImminent = _idle.IsCountingDown(lockMinutes, now, nowUtc);
                    if (LockImminent)
                    {
                        int seconds = Math.Max(1, (int)_idle.Remaining(lockMinutes, now, nowUtc).TotalSeconds);
                        LockCountdownText = $"Locking in {seconds} s";
                        foreach (int at in AnnouncedSeconds)
                        {
                            if (seconds <= at && at < _announcedAt)
                            {
                                _announcedAt = at;
                                LockCountdownAnnouncement = $"Locking in {seconds} s";
                                break;
                            }
                        }
                    }
                    else
                    {
                        _announcedAt = int.MaxValue;
                    }
                }
                else
                {
                    LockImminent = false;
                }

                await Task.Delay(LockImminent ? 1000 : 3000, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // locked
        }
    }

    // ------------------------------------------------------------------ sync progress (Settings, off by default)

    /// <summary>The wallet files taken as their backends stopped, stored in the sync cache at the
    /// lock.</summary>
    private readonly List<(WalletCredentials Wallet, WalletFiles Files)> _taken = new();

    /// <summary>Gets whether Remember sync progress is on and a vault exists to store it
    /// with.</summary>
    internal bool KeepsSyncProgress => _session is not null && AppServices.Instance.Settings.KeepSyncProgress;

    /// <summary>Returns whether Remember sync progress is on and <paramref name="walletId"/> still
    /// belongs to this profile (the files of a removed wallet would only be dropped at the
    /// lock).</summary>
    internal bool KeepsSyncProgressOf(string walletId) =>
        KeepsSyncProgress && Profile.Wallets.Exists(w => w.Id == walletId);

    /// <summary>Returns the files kept for <paramref name="wallet"/> at the last lock, to resume from,
    /// or null when Remember sync progress is off or nothing was kept. The caller disposes
    /// them.</summary>
    internal async Task<WalletFiles?> KeptFilesAsync(WalletCredentials wallet)
    {
        if (!KeepsSyncProgress || _disposed)
        {
            return null;
        }

        try
        {
            return await Task.Run(() => _session!.ReadSync(wallet));
        }
        catch (Exception ex)
        {
            // Whatever failed, the wallet still opens; it is restored and scans again.
            Log.WarnOnce("sync-read", "Stored sync progress could not be read: " + ex.GetType().Name);
            return null;
        }
    }

    /// <summary>Gets the number of wallets whose files wait for the lock to store them (for the checks).</summary>
    internal int TakenCountForCheck
    {
        get
        {
            lock (_taken)
            {
                return _taken.Count;
            }
        }
    }

    /// <summary>Takes the files of a wallet as its backend stopped at the lock; they go into the sync
    /// cache once every backend has stopped. Takes ownership of <paramref name="files"/>.</summary>
    internal void Take(WalletCredentials wallet, WalletFiles files)
    {
        lock (_taken)
        {
            _taken.Add((wallet, files));
        }
    }

    /// <summary>Seals the part of the sync cache that belongs to this profile again without a removed
    /// wallet, so its kept files (its history included) no longer open with this password.</summary>
    private async Task DropFromSyncAsync()
    {
        if (_session is null || !File.Exists(ScanCache.PathFor(AppServices.Instance.VaultPath)))
        {
            return;
        }

        try
        {
            await Task.Run(() => _session.SaveSync([]));
        }
        catch (Exception ex)
        {
            Log.WarnOnce("sync-drop", "Stored sync progress of a removed wallet could not be dropped yet: " + ex.GetType().Name);
        }
    }

    /// <summary>Writes what the backends left (the wallet on screen first) into the part of the sync cache
    /// that belongs to this profile, then zeroes it. A wallet that was not kept scans again, as without
    /// the cache. It is written at every lock while Remember sync progress is on, even when no backend
    /// handed anything over (earlier content is carried forward), so a profile opened with the setting on
    /// always leaves a part its own password reads, and the holder of that password never finds the file
    /// written by another password merely because this profile opened no wallet.</summary>
    private async Task SaveSyncAsync(string? activeId)
    {
        (WalletCredentials Wallet, WalletFiles Files)[] taken;
        lock (_taken)
        {
            taken = _taken.OrderBy(t => t.Wallet.Id == activeId ? 0 : 1).ToArray();
            _taken.Clear();
        }

        try
        {
            if (KeepsSyncProgress)
            {
                await Task.Run(() => _session!.SaveSync(taken));
            }
            else if (_session is not null && !AppServices.Instance.Settings.NeedsReview
                     && File.Exists(ScanCache.PathFor(AppServices.Instance.VaultPath)))
            {
                // With the setting off nothing is kept, so a wallets.cache still beside the vault (earlier versions
                // wrote one at a password change made with a wallet open) is overwritten and deleted, at the lock of
                // either profile alike. Settings read badly may only seem off, so the file then stays.
                string vault = AppServices.Instance.VaultPath;
                await Task.Run(() => ScanCache.Delete(vault));
            }
        }
        catch (ObjectDisposedException)
        {
            // The session closed first (a lock before sleep), so no key is left to store anything with.
        }
        catch (Exception ex)
        {
            // A failure here never blocks the lock, because the session below must close and zero its key whatever
            // happened.
            Log.WarnOnce("sync-save", "Sync progress was not stored: " + ex.GetType().Name);
        }
        finally
        {
            foreach ((_, WalletFiles files) in taken)
            {
                files.Dispose();
            }
        }
    }

    // ------------------------------------------------------------------ lock

    /// <summary>Locks the profile. It tells the shell at once (the wallets leave the screen while the rest runs), then
    /// stops every wallet backend (shredding its files) and closes the session (zeroing its key and overwriting the seeds, keys
    /// and file passwords of its wallets). The shell collects the freed memory once this profile is let go of.</summary>
    [RelayCommand]
    public async Task LockAsync()
    {
        if (_disposed || _lockRequested)
        {
            return;
        }

        _lockRequested = true;
        Task teardown = DisposeAsync().AsTask(); // marks this profile disposed before it yields
        Locking?.Invoke(teardown);
        await teardown;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (WalletViewModel vm in _open.Values)
        {
            vm.HideForLock(); // while its screen still shows, so the texts drawn there are let go of
        }

        AppServices.Instance.Tor.PortTaken -= OnTorPortTaken;
        try { await _cts.CancelAsync(); } catch (ObjectDisposedException) { }

        // The key is zeroed whatever the steps before it do, so a teardown that throws can never leave it in
        // memory behind the lock screen.
        try
        {
            // Text typed while unlocked (a password in Settings, a seed being added) may still be in the
            // text editing buffer, which belongs to the UI thread, and in the holders of the password
            // fields.
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                Controls.SecretTextBox.ScrubEditBuffer();
                Controls.SecretText.ClearAll();
            });

            if (_lockLoop is not null)
            {
                try { await _lockLoop; } catch (OperationCanceledException) { }
            }

            // All backends stop together, since each kill waits for its own process. That includes one
            // started by the add wallet screen (its work saw the cancellation above). With Remember sync
            // progress on, each one first hands over its files, which are stored below with the session key.
            string? activeId = Active?.WalletId;
            WalletViewModel[] open = _closing = _open.Values.ToArray();
            _open.Clear(); // a secure wallet goes with its screen: its files to its folder, if it has one, then its backend
            await WaitForBroadcastsAsync(open, BroadcastWaitForCheck ?? BroadcastWait);
            await Task.WhenAll(open.Select(vm => vm.DisposeAsync().AsTask())
                .Append(AppServices.Instance.ScratchBackends.WhenEndedAsync(_lockToken)));
            await WaitForBroadcastsAsync(open, CutOffWait); // one that was cut off just now still writes what is known of it
            _closing = [];
            AppServices.Instance.Rates.Reset(); // no price service is queried while locked, and its last answer is dropped
            await SaveSyncAsync(activeId);
        }
        finally
        {
            _passwordGuard.ForgetRefused(); // the digests of passwords refused in this session go with it

            // A save in progress finishes first, because locking during the write would drop the change
            // it carries.
            await _saveGate.WaitAsync();
            try
            {
                if (_session is { } session)
                {
                    await Task.Run(session.Dispose); // it waits for a last write before sleep that still runs
                }
            }
            finally
            {
                _saveGate.Release();
            }

            WipeWalletsOutsideTheVault();
            _sessionOnly.Clear();
        }

        _cts.Dispose();
    }

    /// <summary>How long a lock waits for a payment being broadcast (its node request has a longer timeout of its
    /// own): long enough for an answer over a slow circuit, short enough that the lock still happens.</summary>
    internal static readonly TimeSpan BroadcastWait = TimeSpan.FromSeconds(30);

    /// <summary>How long a lock then waits for the vault record of a broadcast it cut off. The call has ended by then, so this
    /// takes a moment, and past it the payment keeps its mark.</summary>
    private static readonly TimeSpan CutOffWait = TimeSpan.FromSeconds(5);

    /// <summary>Gets or sets what stands in for <see cref="BroadcastWait"/> (for the checks).</summary>
    internal TimeSpan? BroadcastWaitForCheck { get; set; }

    /// <summary>Waits (at most <paramref name="limit"/>) for a payment confirmed a moment ago that is still being
    /// sealed and broadcast, before the wallets stop, so it is not cut off and its outcome is written to the vault
    /// while the session is still open. The screen is already gone because the lock is under way. A computer going to
    /// sleep has ended the backends first, so a broadcast there fails at once and is not awaited.</summary>
    private static async Task WaitForBroadcastsAsync(IReadOnlyCollection<WalletViewModel> wallets, TimeSpan limit)
    {
        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (wallets.Any(vm => vm.Relaying) && waited.Elapsed < limit)
        {
            await Task.Delay(200);
        }
    }

    /// <summary>Reduces what a lock leaves in memory that the runtime freed but did not clear (strings of what
    /// was typed or shown). One full collection returns as much memory as possible to the system. Memory still in use
    /// is untouched, and freed memory next to it may remain.</summary>
    internal static void ReleaseFreedMemory() =>
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
}
