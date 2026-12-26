using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Opens a secure wallet, a separate wallet (its own keys, addresses and balance) derived from the seed words
/// of the wallet on screen and a passphrase the user types every time (the Monero seed offset). Nothing about it is
/// stored: not its name, address, restore height or passphrase, whether in the vault, the sync cache, the settings or
/// the log. The passphrase is typed into pinned memory, checked in a throwaway backend (which yields the address shown
/// for comparison with the user's own record), passed to the wallet backend once and zeroed. Optionally, its wallet-rpc
/// files are kept in a folder the user picks every time, under the typed name, encrypted with a password derived from
/// the passphrase. Whichever password opened the vault, decoy or not, this screen does the same work with that
/// profile's own seed.</summary>
public sealed partial class SecureWalletViewModel : ViewModelBase
{
    private readonly ProfileViewModel _profile;
    private readonly WalletCredentials? _base;

    /// <summary>Canceled when the screen is left or the vault locks; whatever it started stops and opens
    /// nothing.</summary>
    private readonly CancellationTokenSource _leave = new();

    // What the opening will use, held between the address check and Open it. Zeroed when the sheet is dismissed or the
    // screen is left.
    private EnteredKeys? _keys;
    private WalletFiles? _kept;
    private WalletCredentials? _pending;
    private string? _pendingFolder;

    private bool Abandoned => _leave.IsCancellationRequested || _profile.IsLocked;

    public SecureWalletViewModel(ProfileViewModel profile)
    {
        _profile = profile ?? throw new ArgumentNullException(nameof(profile));
        _base = profile.SecureBase();
        BaseName = _base?.Name ?? string.Empty;
        CanMake = _base is { Kind: WalletKind.Seed, Mnemonic.Length: > 0 };
    }

    /// <summary>Raised when the user goes back without opening anything.</summary>
    public event Action? Canceled;

    /// <summary>Gets the wallet whose seed words it is derived from.</summary>
    public string BaseName { get; }

    /// <summary>Gets whether that wallet has seed words; watch-only and key-restored wallets have
    /// none.</summary>
    public bool CanMake { get; }

    public bool CantMake => !CanMake;

    public string IntroText =>
        $"Use the seed from “{BaseName}” with a separate passphrase. "
        + "Enter the passphrase each time. The vault does not save the name, address or passphrase.";

    public string NoSeedText => _base?.Kind == WalletKind.ViewOnly
        ? $"“{BaseName}” is watch-only and has no seed, so no secure wallet can come from it. Switch to a wallet made from a seed and return here."
        : $"“{BaseName}” was added from its keys, so Xrypt holds no seed words for it and no secure wallet can come from it. Switch to a wallet made from a seed and return here.";

    /// <summary>Gets a line such as "Mainnet, using the node of “Core Wallet”", because the secure wallet takes both
    /// from that wallet.</summary>
    public string NetworkText => _base is null ? string.Empty
        : $"{_base.Network}, using the node of “{BaseName}”.";

    // ------------------------------------------------------------------ the form

    /// <summary>Gets or sets whether this is the first use, where the passphrase is chosen and typed twice. Otherwise
    /// it is typed once and the address is compared.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAgain))]
    private bool _isFirstTime = true;

    public bool IsAgain
    {
        get => !IsFirstTime;
        set => IsFirstTime = !value;
    }

    partial void OnIsFirstTimeChanged(bool value)
    {
        Error = string.Empty;
        PassphraseConfirm.Clear();
        if (!value && RestoreMode == 2)
        {
            RestoreMode = 0; // "from now" applies only to a wallet that was never used
        }

        UpdateKeptStatus();
    }

    /// <summary>Gets or sets its name for this session (in the switcher) and the name of its files in a kept
    /// folder.</summary>
    [ObservableProperty] private string _name = "Secure wallet";

    partial void OnNameChanged(string value) => UpdateKeptStatus();

    /// <summary>Gets the characters of the passphrase field, in memory the app zeroes and never as a
    /// string.</summary>
    public SecretText Passphrase { get; } = new();

    public SecretText PassphraseConfirm { get; } = new();

    /// <summary>Gets or sets the scan start: 0 full history, 1 from a block height, 2 from the current tip
    /// (first use only).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSpecificHeight))]
    private int _restoreMode;

    public bool IsSpecificHeight => RestoreMode == 1;

    [ObservableProperty] private string _restoreHeightText = string.Empty;

    /// <summary>Gets or sets whether its files are kept in a folder the user picks (off means they are
    /// shredded on close).</summary>
    [ObservableProperty] private bool _keepFiles;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasKeepFolder))]
    private string _keepFolder = string.Empty;

    public bool HasKeepFolder => KeepFolder.Length > 0;

    /// <summary>Gets the folder as typed or picked, without the spaces or quotes a pasted path may
    /// carry.</summary>
    private string FolderPath => (KeepFolder ?? string.Empty).Trim().Trim('"');

    partial void OnKeepFilesChanged(bool value)
    {
        if (!value)
        {
            KeepFolder = string.Empty;
        }

        UpdateKeptStatus();
    }

    partial void OnKeepFolderChanged(string value) => UpdateKeptStatus();

    /// <summary>Gets what the picked folder holds under the typed name, or nothing.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasKeptStatus))]
    private string _keptStatus = string.Empty;

    public bool HasKeptStatus => KeptStatus.Length > 0;

    /// <summary>Counts the folder lookups, so a result that arrives after a newer lookup started is
    /// ignored.</summary>
    private int _keptLook;

    /// <summary>Gets the lookup in progress (for the checks).</summary>
    internal Task KeptLookForCheck { get; private set; } = Task.CompletedTask;

    /// <summary>Reports what the folder holds under the typed name. The disk is read off the UI thread, because a
    /// folder can respond slowly, and a network share is never queried.</summary>
    private void UpdateKeptStatus()
    {
        string name = (Name ?? string.Empty).Trim();
        string folder = FolderPath;
        bool firstTime = IsFirstTime;
        int look = ++_keptLook;
        if (!KeepFiles || folder.Length == 0 || KeptWalletFiles.NameProblem(name) is not null || !Path.IsPathFullyQualified(folder)
            || KeptWalletFiles.IsNetworkPath(folder))
        {
            KeptStatus = string.Empty;
            return;
        }

        KeptLookForCheck = LookAsync();

        async Task LookAsync()
        {
            bool? kept = await Task.Run(() =>
            {
                try
                {
                    return Directory.Exists(folder) ? KeptWalletFiles.AnyKept(folder, name) : (bool?)null;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return null;
                }
            });
            if (look != _keptLook)
            {
                return; // the name or the folder changed in the meantime
            }

            KeptStatus = kept switch
            {
                null => string.Empty,
                false => $"New wallet files for “{name}” will be saved here on close.",
                true when firstTime => $"That folder already contains a wallet named “{name}”. Pick another name, or pick “Opened before”.",
                true => $"That folder contains the files of “{name}”: with the right passphrase it resumes where it stopped, with no scan.",
            };
        }
    }

    /// <summary>The minimum passphrase length when its files are kept in a folder, because anyone with that folder and
    /// the seed words can guess passphrases against the files at the cost of one derivation per guess.</summary>
    internal const int MinKeptPassphraseLength = 12;

    /// <summary>Raised when the folder picker could not return a folder on this computer.</summary>
    internal void FolderNotLocal()
    {
        // Cleared first, so a closed callout shows again when the same text returns.
        Error = string.Empty;
        Error = KeptWalletFiles.NotLocalText;
    }

    [RelayCommand]
    private void ClearFolder() => KeepFolder = string.Empty;

    [ObservableProperty] private string _error = string.Empty;
    [ObservableProperty] private bool _busy;

    // ------------------------------------------------------------------ address confirmation

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAnnouncement))]
    private bool _showConfirm;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAnnouncement))]
    private string _addressStart = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAnnouncement))]
    private string _addressEnd = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAnnouncement))]
    private string _confirmText = string.Empty;

    /// <summary>Gets the screen reader text read when the sheet opens: the beginning and end of the address, then what
    /// to do with them.</summary>
    public string ConfirmAnnouncement => ShowConfirm
        ? $"Is this the right wallet? Its address begins with {AddressStart} and ends with {AddressEnd}. {ConfirmText}"
        : string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHeightNote))]
    private string _heightNote = string.Empty;

    public bool HasHeightNote => HeightNote.Length > 0;

    /// <summary>Checks the input, then opens the wallet in a throwaway backend to obtain its address, which the sheet
    /// shows for comparison with the user's notes. Nothing is opened for use yet and nothing is stored.</summary>
    [RelayCommand]
    private async Task OpenAsync()
    {
        if (Busy || ShowConfirm || _base is not { } parent || !CanMake)
        {
            return;
        }

        Error = string.Empty;
        string name = (Name ?? string.Empty).Trim();
        if (KeptWalletFiles.NameProblem(name) is { } nameProblem)
        {
            Error = nameProblem;
            return;
        }

        if (Passphrase.IsEmpty)
        {
            Error = IsFirstTime ? "Pick its passphrase and type it twice." : "Type its passphrase.";
            return;
        }

        if (IsFirstTime && PassphrasePolicy.PassphraseProblem(Passphrase.Span, PassphraseConfirm.Span) is { } passphraseProblem)
        {
            Error = passphraseProblem;
            return;
        }

        if (parent.SeedOffset.Length > 0 && Passphrase.Span.SequenceEqual(parent.SeedOffset))
        {
            Error = $"That is the passphrase of “{parent.Name}” itself: with these words it opens that same wallet, not a separate one.";
            return;
        }

        if (KeepFiles && Passphrase.Length < MinKeptPassphraseLength)
        {
            Error = $"Once its files are kept in a folder, anyone with that folder and the seed words can guess passphrases against them: use {MinKeptPassphraseLength} characters or more.";
            return;
        }

        string? folder = null;
        if (KeepFiles)
        {
            folder = FolderPath;
            string chosen = folder;
            bool isNew = IsFirstTime;
            List<(string Folder, string FileName)> taken = WalletViewModel.SecureFilePlaces(_profile);
            Busy = true;
            string? folderProblem;
            try
            {
                // Off the UI thread, because the folder, its link targets and its content are read from the
                // disk.
                folderProblem = await Task.Run(() =>
                {
                    try
                    {
                        return KeptWalletFiles.FolderProblem(chosen, AppServices.Instance.OwnFolders)
                            ?? (taken.Any(t => KeptWalletFiles.IsSamePlace(t.Folder, t.FileName, chosen, name))
                                ? $"An open secure wallet already saves its files there as “{name}”. Pick another name or folder."
                                : null)
                            ?? (isNew && KeptWalletFiles.AnyKept(chosen, name)
                                ? $"That folder already contains a wallet named “{name}”. Pick another name, or pick “Opened before”."
                                : null);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
                    {
                        return "That folder is not readable: " + ex.Message;
                    }
                });
            }
            finally
            {
                Busy = false;
            }

            if (folderProblem is not null || Abandoned)
            {
                Error = folderProblem ?? string.Empty;
                return;
            }
        }

        ulong height = 0;
        if (RestoreMode == 1)
        {
            if (!BlockHeight.TryParse(RestoreHeightText, out height))
            {
                Error = "Type the block height to scan from, for example 3150000 (or scan the full history).";
                return;
            }

            if (RestoreHeights.IsBeyondPlausibleTip(height, parent.Network, DateTimeOffset.UtcNow))
            {
                Error = string.Create(CultureInfo.InvariantCulture, $"Restore height {height:N0} is above any height the chain can have reached. Look for a typo.");
                return;
            }
        }

        if (AppServices.Instance.NodeRouteProblem(parent.DaemonAddress) is { } route)
        {
            Error = route; // the node cannot be reached this way, however long the wait
            return;
        }

        bool firstTime = IsFirstTime;
        bool fromNow = firstTime && RestoreMode == 2;
        Busy = true;
        EnteredKeys? keys = null;
        WalletFiles? kept = null;
        try
        {
            // From here on the passphrase exists only inside the keys, so the fields are zeroed now (another attempt
            // is typed again).
            var offset = new CharSecret(Passphrase.Span);
            Passphrase.Clear();
            PassphraseConfirm.Clear();
            CharSecret password;
            try
            {
                password = folder is null
                    ? CharSecret.RandomHex(24)
                    : await Task.Run(() => KeptWalletFiles.DeriveFilePassword(offset.Span, parent.Mnemonic, parent.Network));
            }
            catch
            {
                offset.Dispose();
                throw;
            }

            keys = new EnteredKeys(offset, password);
            if (folder is not null)
            {
                ProfileViewModel.ReleaseFreedMemory(); // the working memory of the derivation, as after every key derivation
                try
                {
                    kept = await Task.Run(() => KeptWalletFiles.Read(folder, name));
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
                {
                    Error = $"The files named “{name}” in that folder are not readable: {ex.Message} Pick another name or folder.";
                    return;
                }
            }

            if (Abandoned)
            {
                return;
            }

            if (fromNow)
            {
                ulong tip = await TipAsync(parent.DaemonAddress, parent.TrustFor(parent.DaemonAddress), _leave.Token);
                if (Abandoned)
                {
                    return;
                }

                if (tip == 0)
                {
                    Error = "The node could not report the chain height, so starting from now is not possible. Scan the full history, or type a block height.";
                    return;
                }

                height = RestoreHeights.ForNewSeed(tip, parent.Network, DateTimeOffset.UtcNow);
            }

            var wallet = new WalletCredentials
            {
                Name = name,
                Kind = WalletKind.Seed,
                Network = parent.Network,
                Mnemonic = parent.Mnemonic,
                RestoreHeight = height,
                DaemonAddress = parent.DaemonAddress,
            };

            // The node of the stored wallet comes with its pinned certificate, or with the choice to use it without
            // checking, held for this session only like everything else of a secure wallet. A node not pinned yet is
            // read first when the secure wallet starts, as any other is.
            if (parent.PinFor(parent.DaemonAddress) is { } pin)
            {
                wallet.SetPin(wallet.DaemonAddress, pin);
            }
            else if (parent.IsUnchecked(parent.DaemonAddress))
            {
                wallet.MarkUnchecked(wallet.DaemonAddress, skip: true);
            }

            EnteredKeys check = keys;
            WalletFiles? keptFiles = kept;
            string address;
            try
            {
                address = ValidateForCheck is { } validate
                    ? await validate(wallet, check, keptFiles)
                    : await _profile.RunWithBackendAsync(async ct =>
                    {
                        await using MoneroWalletService svc = await AppServices.Instance.CreateHelperServiceAsync(wallet.DaemonAddress, ct);
                        return await svc.ValidateSecureWalletAsync(wallet, check, keptFiles, ct);
                    }, _leave.Token);
            }
            catch (Exception ex) when (keptFiles is not null && ex is MoneroRpcClient.MoneroRpcException or InvalidDataException)
            {
                // open_wallet refused the password, or the files opened to another address, so they are not the files
                // of this passphrase.
                Error = KeptFilesRefusedText(name, parent.Name);
                return;
            }

            if (Abandoned)
            {
                return;
            }

            if (_profile.NameOfWalletWithAddress(address) is { } stored)
            {
                Error = $"That passphrase opens “{stored}”, which this vault already holds.";
                return;
            }

            if (_profile.SessionWalletWithAddress(address) is { } open)
            {
                Error = $"That secure wallet is open already, as “{open}”: choose it from the wallet list.";
                return;
            }

            wallet.Address = address;
            (_pending, _pendingFolder, _keys, _kept) = (wallet, folder, keys, kept);
            keys = null;
            kept = null;
            AddressStart = address[..8];
            AddressEnd = address[^8..];
            ConfirmText = firstTime
                ? "Note the beginning and end of its address on paper, together with the passphrase. Compare them next time: another address means the passphrase was typed another way, and that wallet is empty."
                : "Compare them with the beginning and end you noted. If they do not match, the passphrase was typed another way: go back and type it again. Funds sent to that other wallet are lost unless the same typo is typed again.";
            HeightNote = fromNow
                ? string.Create(CultureInfo.InvariantCulture, $"Save the restore height ({height:N0}) for next time. Earlier blocks are skipped.")
                : string.Empty;
            ShowConfirm = true;
        }
        catch (FileNotFoundException)
        {
            Error = "monero-wallet-rpc is not available, so the wallet cannot open. Set it up in Settings first.";
        }
        catch (NodeNeedsRouteException ex)
        {
            Error = ex.Message; // Settings changed meanwhile
        }
        catch (TorNotReadyException)
        {
            Error = "The built-in Tor is not connected yet, so the node is out of reach. Try again shortly.";
        }
        catch (NodeCertificateUnreadableException)
        {
            // The node's certificate is read before the seed reaches it; the passphrase was never tried.
            Error = NodeCertificateUnreadableException.Reason + " Check the node and try again.";
        }
        catch (OperationCanceledException) when (Abandoned)
        {
            // the screen was left or the vault locked, so there is nothing to open or show
        }
        catch (MoneroProcessManager.BackendNotClosedException ex)
        {
            Error = ex.Message; // no backend started, so the passphrase was never tried
        }
        catch (Exception ex)
        {
            Error = "No wallet could be opened with that passphrase: " + ex.Message;
        }
        finally
        {
            keys?.Dispose();
            kept?.Dispose();
            Busy = false;
        }
    }

    /// <summary>Returns the message for files kept under <paramref name="name"/> that do not open. Their password is
    /// derived from the passphrase and from the seed words as the vault holds them now, so either a typo or the same
    /// seed added again in another form ends up here.</summary>
    internal static string KeptFilesRefusedText(string name, string parentName) =>
        $"The files named “{name}” in that folder do not open with this passphrase. Check the passphrase (a typo makes it another wallet), or pick another name. "
        + $"If the seed of “{parentName}” was added again in another form since then (24 words instead of 25, for example), files kept earlier do not open either: pick another name, and it scans again.";

    /// <summary>Gets or sets what supplies the address instead of a throwaway backend (for the
    /// checks).</summary>
    internal Func<WalletCredentials, EnteredKeys, WalletFiles?, Task<string>>? ValidateForCheck { get; set; }

    /// <summary>Shows the sheet as after a check that produced the address of <paramref name="wallet"/> (for the
    /// checks).</summary>
    internal void ShowConfirmForCheck(WalletCredentials wallet, EnteredKeys keys, WalletFiles? kept, string? folder)
    {
        (_pending, _pendingFolder, _keys, _kept) = (wallet, folder, keys, kept);
        AddressStart = wallet.Address[..8];
        AddressEnd = wallet.Address[^8..];
        ShowConfirm = true;
    }

    /// <summary>Handles Open it: the secure wallet opens for use and takes over the
    /// screen.</summary>
    [RelayCommand]
    private void ConfirmOpen()
    {
        if (_pending is not { } wallet || _keys is not { } keys || _profile.IsLocked)
        {
            CancelConfirm();
            return;
        }

        // The files read from the folder, now paired with the address they must open to (the same arrays, zeroed
        // once).
        WalletFiles? kept = _kept is { } k ? new WalletFiles(k.Keys, k.Cache, wallet.Address) : null;
        var session = new SecureWalletSession(keys, kept, _pendingFolder, wallet.Name, BaseName);
        (_pending, _pendingFolder, _keys, _kept) = (null, null, null, null);
        ShowConfirm = false;
        _profile.OpenSessionWallet(wallet, session); // the shell shows it
    }

    [RelayCommand]
    private void CancelConfirm()
    {
        ShowConfirm = false;
        DropPending();
    }

    [RelayCommand]
    private void Cancel()
    {
        Leave();
        Canceled?.Invoke();
    }

    /// <summary>Zeroes what was typed or waits to open, and stops work in progress, when the screen is left or the
    /// vault locks.</summary>
    internal void Leave()
    {
        _leave.Cancel();
        DropPending();
        Passphrase.Clear();
        PassphraseConfirm.Clear();
        SecretTextBox.ScrubEditBuffer();
    }

    private void DropPending()
    {
        _keys?.Dispose();
        _kept?.Dispose();
        (_pending, _pendingFolder, _keys, _kept) = (null, null, null, null);
        AddressStart = AddressEnd = HeightNote = string.Empty;
    }

    /// <summary>Returns the node height, or 0 when the node is unreachable, too slow to answer or still
    /// syncing.</summary>
    private static async Task<ulong> TipAsync(string daemon, NodeTrust trust, CancellationToken ct)
    {
        try
        {
            DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(daemon, await AppServices.Instance.GetNetworkProxyAsync(daemon, ct), trust, ct);
            return probe.StillSyncing ? 0 : probe.Height;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return 0;
        }
    }
}
