using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
// The DaemonAddress property of this view model hides the Engine helper class of the same name.
using DaemonUrl = Xrypt.Engine.Rpc.DaemonAddress;

namespace Xrypt.App.ViewModels;

/// <summary>The first-run flow. It either generates a new Monero seed (through monero-wallet-rpc,
/// never by hand) with a required backup step, in which the user checks three random words or saves
/// a plaintext backup file, or imports an existing seed. The same choices apply to the optional
/// duress decoy.</summary>
public sealed partial class CreateWalletViewModel : ViewModelBase
{
    // --- passwords: field characters in memory the app zeroes, never strings ---
    public SecretText MainPassword { get; } = new();
    public SecretText MainPasswordConfirm { get; } = new();
    [ObservableProperty] private string _strengthLabel = string.Empty;

    // --- duress ---
    [ObservableProperty] private bool _enableDuress;
    public SecretText DuressPassword { get; } = new();
    public SecretText DuressPasswordConfirm { get; } = new();
    [ObservableProperty] private bool _wipeRealOnDuress;
    [ObservableProperty] private bool _createNewDuress = true;
    [ObservableProperty] private string _duressMnemonic = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DecoySeedOnScreen))]
    private bool _duressSeedGenerated;
    /// <summary>Gets or sets the seed offset passphrase of an imported decoy seed; ignored for a generated
    /// decoy.</summary>
    [ObservableProperty] private string _duressSeedOffset = string.Empty;

    /// <summary>The chain tip captured when the decoy seed was generated, which is its starting
    /// point. A new seed has no earlier history, so scanning from the moment of generation is
    /// always correct and avoids a full chain scan.</summary>
    private ulong _duressRestoreHeight;

    /// <summary>The primary address monero-wallet-rpc returned for each seed generated here, keyed
    /// by its words. Every seed is sealed with its address, because a slot whose seed wallet has
    /// none would show whoever opens it that this profile was never opened.</summary>
    internal (string mnemonic, string address)? GeneratedRealAddress { get; set; }
    internal (string mnemonic, string address)? GeneratedDuressAddress { get; set; }

    // --- network and node ---
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMainnet))]
    [NotifyPropertyChangedFor(nameof(OnTestNetwork))]
    [NotifyPropertyChangedFor(nameof(TestNetworkTitle))]
    [NotifyPropertyChangedFor(nameof(TestNetworkText))]
    private int _networkIndex;                 // 0 mainnet, 1 stagenet, 2 testnet
    [ObservableProperty] private string _daemonAddress = DefaultLocalDaemon(1);

    private static string DefaultLocalDaemon(int networkIndex) =>
        $"http://127.0.0.1:{networkIndex switch { 1 => "38081", 2 => "28081", _ => "18081" }}";

    /// <summary>Gets whether the mainnet network (real money) is selected, which drives the warning banner. Not
    /// for the user's own local regtest chain, which uses mainnet addresses but holds no real money.</summary>
    public bool IsMainnet => NetworkIndex == 0 && !IsLocalTestChain;

    /// <summary>Gets whether the node is a private test chain on this computer (a local <c>monerod
    /// --regtest</c>).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMainnet))]
    [NotifyPropertyChangedFor(nameof(OnTestNetwork))]
    [NotifyPropertyChangedFor(nameof(TestNetworkTitle))]
    [NotifyPropertyChangedFor(nameof(TestNetworkText))]
    private bool _isLocalTestChain;

    /// <summary>Gets whether a test network is selected, as the yellow warning at the top says (see <see
    /// cref="TestNetwork"/>).</summary>
    public bool OnTestNetwork => TestNetwork.Name(NetworkIndex, IsLocalTestChain) is not null;

    public string TestNetworkTitle => TestNetwork.Name(NetworkIndex, IsLocalTestChain) is { } name ? TestNetwork.Title(name) : string.Empty;

    public string TestNetworkText => TestNetwork.Name(NetworkIndex, IsLocalTestChain) is { } name ? TestNetwork.Text(name) : string.Empty;

    private CancellationTokenSource? _chainProbe;

    partial void OnDaemonAddressChanged(string value)
    {
        ShowPlainHttpNote = NodeProtections.IsPlainHttp(value.Trim());
        _ = ProbeTestChainAsync(value);
    }

    /// <summary>Asks the node which chain it runs, debounced while the address is being
    /// typed.</summary>
    private async Task ProbeTestChainAsync(string address)
    {
        _chainProbe?.Cancel();
        var cts = _chainProbe = new CancellationTokenSource();
        try
        {
            await Task.Delay(350, cts.Token);
            bool testChain = await MoneroDiagnostics.IsLocalTestChainAsync(address, await AppServices.Instance.GetNetworkProxyAsync(address, cts.Token), cts.Token);
            if (!cts.IsCancellationRequested)
            {
                IsLocalTestChain = testChain;
            }
        }
        catch (OperationCanceledException)
        {
            // superseded by a newer address
        }
        catch (TorNotReadyException)
        {
            // Built-in Tor is not connected, so the node cannot be asked and is not treated as a
            // test chain.
        }
    }

    /// <summary>Gets the network route, the built-in Tor for a new install, or Direct (see <see
    /// cref="RouteChoiceViewModel"/>). This screen is shown while no vault exists; should one appear meanwhile (a
    /// restore from Settings), Settings decide again. They also decide while a copy of a missing vault is still here, since
    /// its wallets would use the route chosen here once it is restored.</summary>
    public RouteChoiceViewModel Route { get; } = new(offered: !VaultStore.IsLockedHere(AppServices.Instance.VaultPath));

    /// <summary>Gets the public node list (the same list as in Settings); picking one fills node and
    /// network.</summary>
    [ObservableProperty] private IReadOnlyList<object> _presetNodes = RemoteNodes.Grouped();
    [ObservableProperty] private RemoteNode? _selectedPreset;

    /// <summary>Gets whether the node field holds a plain http:// node on another computer, which gets the closable note
    /// under it.</summary>
    [ObservableProperty] private bool _showPlainHttpNote;

    partial void OnSelectedPresetChanged(RemoteNode? value)
    {
        if (value is null)
        {
            return;
        }

        DaemonAddress = value.Url;
        NetworkIndex = value.NetworkIndex;
    }

    // When the user changes the network while the node is still a default localhost address, the
    // port moves to the matching default (mainnet 18081, stagenet 38081, testnet 28081). A custom
    // host stays as it is.
    partial void OnNetworkIndexChanged(int value)
    {
        string port = value switch { 1 => "38081", 2 => "28081", _ => "18081" };
        string current = (DaemonAddress ?? string.Empty).Trim();
        if (value == 0 && ProtectedDefault(current) is { } offered)
        {
            DaemonAddress = _autoNode = offered.Url;
        }
        else if (value != 0 && _autoNode is not null && string.Equals(current, _autoNode, StringComparison.Ordinal))
        {
            _autoNode = null;
            DaemonAddress = $"http://127.0.0.1:{port}"; // leaving mainnet: the node offered for it is no node for this network
        }
        else if (current is "http://127.0.0.1:18081" or "http://127.0.0.1:38081" or "http://127.0.0.1:28081"
                    or "http://localhost:18081" or "http://localhost:38081" or "http://localhost:28081"
                    or "")
        {
            DaemonAddress = $"http://127.0.0.1:{port}";
        }

        _seedEpoch++; // a seed still being created belongs to the previous network and is discarded when it arrives

        // Chain-specific state must not survive a network change. A generation tip captured on the
        // previous chain can be far above the tip of the new one, and sealing it would hide
        // incoming funds until that chain grows past it, perhaps never. Generated seeds must be
        // created again on the new network (their backup file also names the network); typed import
        // seeds are kept, since a mnemonic is independent of the network, but their height resets
        // to full history.
        RealSeedGenerated = false;
        RealVerified = false;
        RealBackedUp = false;
        RealSeedWords.Clear();
        if (CreateNewReal)
        {
            RealMnemonic = string.Empty;
        }

        DuressSeedGenerated = false;
        if (CreateNewDuress)
        {
            DuressMnemonic = string.Empty;
        }

        _duressRestoreHeight = 0;
        _generatedRestoreHeight = 0;
        GeneratedRealAddress = GeneratedDuressAddress = null;
        RestoreHeightText = string.Empty;
        RestoreMode = 0;
    }

    // --- real wallet seed ---
    [ObservableProperty] private bool _createNewReal = true;        // generate or import
    [ObservableProperty] private string _realMnemonic = string.Empty;
    /// <summary>Gets or sets the seed offset passphrase of an imported real seed; ignored (forced empty) for a
    /// generated seed.</summary>
    [ObservableProperty] private string _realSeedOffset = string.Empty;

    /// <summary>Gets the optional passphrase chosen for the generated real seed (see <see
    /// cref="PassphrasePolicy.ForNewSeed"/>), typed twice. A backup file saved before it changed no longer states that
    /// the wallet needs one, so it must be saved again.</summary>
    [ObservableProperty] private string _realPassphrase = string.Empty;
    [ObservableProperty] private string _realPassphraseConfirm = string.Empty;

    partial void OnRealPassphraseChanged(string value) => RealBackedUp = false;

    partial void OnRealMnemonicChanged(string value) => ClearDrawnSeed(value);

    partial void OnDuressMnemonicChanged(string value) => ClearDrawnSeed(value);

    // However a seed leaves this screen, what drawing it left goes as well.
    private static void ClearDrawnSeed(string seed)
    {
        if (seed.Length == 0)
        {
            Controls.DrawnText.ClearSoon();
        }
    }

    /// <summary>Gets or sets the height typed for an import from a specific block. It is parsed strictly
    /// (digits with optional thousands separators), because a culture-bound number box can silently drop a
    /// value such as "2.800.000".</summary>
    [ObservableProperty] private string _restoreHeightText = string.Empty;

    /// <summary>The restore height of the generated real seed (the node tip before generation minus a
    /// margin).</summary>
    private ulong _generatedRestoreHeight;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RealSeedOnScreen))]
    private bool _realSeedGenerated;           // true only after generation
    [ObservableProperty] private bool _realVerified;
    [ObservableProperty] private bool _realBackedUp;

    /// <summary>Gets the result of saving the backup file, shown on the seed card. It is empty until a file is
    /// saved, and again once the words or their passphrase change, since that file no longer matches.</summary>
    [ObservableProperty] private string _backupNotice = string.Empty;

    partial void OnRealBackedUpChanged(bool value)
    {
        if (!value)
        {
            BackupNotice = string.Empty;
        }
    }

    // Scan start for an import: 0 full history, 1 from a specific block, 2 from now. Full history
    // is the default because an imported seed may hold funds of any age, and the faster options are
    // a deliberate choice. Generated seeds do not use this selector; they always scan from their
    // own generation tip.
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSpecificHeight))]
    private int _restoreMode;

    public bool IsSpecificHeight => RestoreMode == 1;

    /// <summary>Whether the user was told that the node could not confirm the typed height and pressed Create
    /// again.</summary>
    private bool _unverifiedHeightAccepted;

    partial void OnRestoreHeightTextChanged(string value) => _unverifiedHeightAccepted = false;
    partial void OnRestoreModeChanged(int value) => _unverifiedHeightAccepted = false;

    // --- backup check ---
    [ObservableProperty] private string _verifyPrompt1 = string.Empty;
    [ObservableProperty] private string _verifyPrompt2 = string.Empty;
    [ObservableProperty] private string _verifyPrompt3 = string.Empty;
    [ObservableProperty] private string _verifyInput1 = string.Empty;
    [ObservableProperty] private string _verifyInput2 = string.Empty;
    [ObservableProperty] private string _verifyInput3 = string.Empty;
    [ObservableProperty] private string _verifyMessage = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RealSeedOnScreen))]
    [NotifyPropertyChangedFor(nameof(DecoySeedOnScreen))]
    private bool _showVerifyOverlay;

    /// <summary>Gets whether the words are hidden while the backup check is open, so they are typed from paper
    /// and not read from beside the sheet.</summary>
    public bool RealSeedOnScreen => RealSeedGenerated && !ShowVerifyOverlay;

    public bool DecoySeedOnScreen => DuressSeedGenerated && !ShowVerifyOverlay;

    private int[] _verifyIndices = System.Array.Empty<int>();

    /// <summary>Gets the generated seed as numbered words for the display grid.</summary>
    public System.Collections.ObjectModel.ObservableCollection<SeedWord> RealSeedWords { get; } = new();

    // --- address confirmation for an imported seed (a required stop before sealing) ---
    [ObservableProperty] private bool _showAddressConfirm;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasConfirmRealAddress))]
    private string _confirmRealAddress = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasConfirmDuressAddress))]
    private string _confirmDuressAddress = string.Empty;

    public bool HasConfirmRealAddress => !string.IsNullOrEmpty(ConfirmRealAddress);

    /// <summary>Gets whether an imported seed on the address sheet has 24 or 12 words. Those carry no checksum word, so
    /// monero-wallet-rpc opens a mistyped one as another wallet, and comparing the address is the only check.</summary>
    [ObservableProperty] private bool _confirmSeedHasNoChecksum;

    /// <summary>Returns the number of words of a seed.</summary>
    internal static int SeedWordCount(string mnemonic) => mnemonic.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Length;
    public bool HasConfirmDuressAddress => !string.IsNullOrEmpty(ConfirmDuressAddress);

    // Everything needed to seal, captured in the first phase, so nothing the user touches under the
    // confirmation overlay (such as the duress checkbox) can change what gets sealed.
    private WalletCredentials? _pendingMain;
    private WalletCredentials? _pendingDuress;
    private PendingPasswords? _pendingPasswords;

    /// <summary>The passwords of a vault waiting for address confirmation, kept sealed in RAM (<see
    /// cref="RamSeal"/>, with a key of their own) for as long as the user takes to compare, rather
    /// than in the clear. Disposing zeroes the key, so nothing sealed under it opens
    /// again.</summary>
    internal sealed class PendingPasswords : IDisposable
    {
        private readonly RamSeal _seal = new();
        private readonly byte[] _main;
        private readonly byte[]? _duress;

        /// <param name="duress">Empty when the vault has no duress password.</param>
        public PendingPasswords(ReadOnlySpan<char> main, ReadOnlySpan<char> duress)
        {
            try
            {
                _main = _seal.Seal(System.Runtime.InteropServices.MemoryMarshal.AsBytes(main));
                _duress = duress.IsEmpty ? null : _seal.Seal(System.Runtime.InteropServices.MemoryMarshal.AsBytes(duress));
            }
            catch
            {
                _seal.Dispose();
                throw;
            }
        }

        /// <summary>Returns the main password in a pinned array the caller zeroes (<see
        /// cref="PinnedSecret.FromPassword"/> does).</summary>
        public char[] Main() => Open(_main);

        public char[]? Duress() => _duress is null ? null : Open(_duress);

        /// <summary>Returns both passwords in pinned arrays the caller zeroes. When the second cannot be opened,
        /// the first is zeroed before the error propagates, so no caller is left holding it.</summary>
        public (char[] Main, char[]? Duress) OpenBoth()
        {
            char[] main = Main();
            try
            {
                return (main, Duress());
            }
            catch
            {
                Array.Clear(main);
                throw;
            }
        }

        /// <summary>Returns the sealed forms, which hold no plaintext (for the checks).</summary>
        internal IEnumerable<byte[]> SealedForms => _duress is null ? [_main] : [_main, _duress];

        private char[] Open(byte[] sealedChars)
        {
            using PinnedSecret plain = _seal.Unseal(sealedChars);
            char[] chars = GC.AllocateUninitializedArray<char>(plain.Length / sizeof(char), pinned: true);
            System.Runtime.InteropServices.MemoryMarshal.Cast<byte, char>(plain.Span).CopyTo(chars);
            return chars;
        }

        public void Dispose() => _seal.Dispose();
    }

    /// <summary>Gets the sealed passwords waiting under the address confirmation (for the
    /// checks).</summary>
    internal PendingPasswords? PendingPasswordsForChecks => _pendingPasswords;

    /// <summary>Holds the typed passwords as the address confirmation does, without a backend (for the
    /// checks).</summary>
    internal void HoldPasswordsForCheck()
    {
        _pendingPasswords?.Dispose();
        _pendingPasswords = new PendingPasswords(MainPassword.Span, EnableDuress ? DuressPassword.Span : default);
    }

    /// <summary>Cleans up when the screen is left for Settings, which build a new one when they close. Nothing typed
    /// or held here is used again, so the key of the held passwords and the password fields are zeroed, the seeds
    /// dropped and the node check stopped. The text editing buffer is wiped as the fields leave the
    /// screen.</summary>
    internal void Leave()
    {
        _seedEpoch++; // a seed still being created is not shown
        _leaving.Cancel(); // and its generation stops
        _leaving = new CancellationTokenSource();
        _chainProbe?.Cancel();
        Backups.Scrub(); // a question or the encrypted sheet still open ends, its passphrase zeroed, and writes nothing
        CancelAddressConfirm();
        ClearPasswords();
        RealMnemonic = DuressMnemonic = string.Empty;
        RealSeedOffset = DuressSeedOffset = string.Empty;
        RealPassphrase = RealPassphraseConfirm = string.Empty;
        RealSeedWords.Clear();

        // With the words gone, nothing may still say that a seed was created, checked or saved: the form would let
        // a vault be sealed with an empty seed, or save a backup file without words.
        RealSeedGenerated = RealVerified = RealBackedUp = false;
        DuressSeedGenerated = false;
        _generatedRestoreHeight = _duressRestoreHeight = 0;
        GeneratedRealAddress = GeneratedDuressAddress = null;
        ShowVerifyOverlay = false;
        _verifyIndices = System.Array.Empty<int>();
        VerifyInput1 = VerifyInput2 = VerifyInput3 = string.Empty;
        VerifyMessage = string.Empty;
        BackupNotice = string.Empty;
    }

    // --- status ---
    [ObservableProperty] private string _error = string.Empty;
    [ObservableProperty] private bool _busy;

    /// <summary>Gets or sets the save handler supplied by the view: (file contents, suggested name) to saved or
    /// not. It uses the platform save dialog. The contents are asked for once the place is chosen and are null when the
    /// screen was left, or the seed changed, while the dialog was open; then nothing is written.</summary>
    public Func<Func<string?>, string, Task<bool>>? SaveBackupHandler { get; set; }

    /// <summary>Gets the question about a synced folder and the sheet of the encrypted backup, both shown over this
    /// screen while open.</summary>
    public BackupSaving Backups { get; } = new();

    public event Action? Created;

    /// <summary>Gets whether the vault is being written, which cannot be stopped; the lock screen follows.</summary>
    [ObservableProperty] private bool _sealing;

    /// <summary>Gets whether the screen was opened from the lock screen of a missing vault, whose copy can still be
    /// restored there, so there is a screen to go back to.</summary>
    public bool CanGoBack { get; init; }

    /// <summary>Raised when the user goes back to the lock screen without creating a vault.</summary>
    public event Action? BackRequested;

    [RelayCommand]
    private void Back()
    {
        if (CanGoBack && !Busy)
        {
            BackRequested?.Invoke();
        }
    }

    public CreateWalletViewModel()
    {
        // Prefilled from the saved settings, so node and network are configured once.
        string daemon = AppServices.Instance.DefaultDaemonAddress;
        _networkIndex = AppServices.Instance.DefaultNetworkIndex;
        _daemonAddress = string.IsNullOrWhiteSpace(daemon) ? DefaultLocalDaemon(_networkIndex) : daemon;
        if (_networkIndex == 0 && ProtectedDefault(_daemonAddress) is { } offered)
        {
            _daemonAddress = _autoNode = offered.Url; // a mainnet wallet starts on a node that authenticates itself
        }

        _presetNodes = RemoteNodes.Grouped(withOnion: Route.RouteMode != 0);
        _showPlainHttpNote = NodeProtections.IsPlainHttp(_daemonAddress);
        Route.Changed += OnRouteChanged;
        _ = ProbeTestChainAsync(_daemonAddress);
        MainPassword.Changed += OnMainPasswordChanged;
    }

    /// <summary>The node this screen put in the field for a mainnet wallet, so it can follow the route and go back when the
    /// network changes; null when it did not (a node the user typed or picked is never touched).</summary>
    private string? _autoNode;

    /// <summary>Returns the protected public node a new mainnet wallet is offered in place of the stock address on this
    /// computer: on the built-in Tor its .onion node, otherwise its https:// node. Null when the field holds a node the user
    /// chose, or the default node in Settings was changed.</summary>
    private RemoteNode? ProtectedDefault(string field) =>
        RemoteNodes.IsStockField(field, AppServices.Instance.Settings.DefaultDaemonAddress) ? RemoteNodes.DefaultFor(0, builtInTor: Route.RouteMode == 1) : null;

    private void OnRouteChanged()
    {
        PresetNodes = RemoteNodes.Grouped(withOnion: Route.RouteMode != 0);
        if (_autoNode is not null && string.Equals((DaemonAddress ?? string.Empty).Trim(), _autoNode, StringComparison.Ordinal)
            && RemoteNodes.DefaultFor(0, builtInTor: Route.RouteMode == 1) is { } node)
        {
            DaemonAddress = _autoNode = node.Url; // the offered node follows the route
        }
    }

    private MoneroNetwork Network => NetworkIndex switch
    {
        1 => MoneroNetwork.Stagenet,
        2 => MoneroNetwork.Testnet,
        _ => MoneroNetwork.Mainnet,
    };

    // Strength meter: 0 to 5 segments and a color band (weak, fair, strong).
    [ObservableProperty] private int _strengthScore;
    [ObservableProperty] private bool _strengthIsFair;
    [ObservableProperty] private bool _strengthIsStrong;

    private void OnMainPasswordChanged()
    {
        ReadOnlySpan<char> value = MainPassword.Span;
        var (level, bits) = PasswordStrength.Evaluate(value);
        StrengthScore = (int)level;
        StrengthIsFair = level == StrengthLevel.Fair;
        StrengthIsStrong = level >= StrengthLevel.Strong;
        StrengthLabel = value.Length == 0
            ? string.Empty
            : level < PasswordStrength.MinimumAccepted
                ? "Easy to guess"
                : $"{LevelName(level)} · roughly {bits.ToString("0", System.Globalization.CultureInfo.InvariantCulture)} bits";
    }

    private void ClearPasswords()
    {
        MainPassword.Clear();
        MainPasswordConfirm.Clear();
        DuressPassword.Clear();
        DuressPasswordConfirm.Clear();
    }

    internal static string LevelName(StrengthLevel level) => level switch
    {
        StrengthLevel.VeryWeak => "Very weak",
        StrengthLevel.Weak => "Weak",
        StrengthLevel.Fair => "Fair",
        StrengthLevel.Strong => "Strong",
        StrengthLevel.VeryStrong => "Very strong",
        _ => string.Empty,
    };

    // Switching between Generate and Import fully resets the seed state of that profile. Otherwise
    // a seed left over from the other mode keeps its origin while the mode changes: generate a
    // seed, switch to Import and type an offset, and CreateNewReal becomes false, so
    // PassphrasePolicy would seal that generated seed with an offset and unlock would restore a
    // different, empty wallet than the backup, losing funds silently. Clearing on switch keeps
    // CreateNewReal and CreateNewDuress consistent with what each seed really is.
    partial void OnCreateNewRealChanged(bool value)
    {
        RealMnemonic = string.Empty;
        RealSeedOffset = string.Empty;
        RealPassphrase = RealPassphraseConfirm = string.Empty;
        RealSeedGenerated = false;
        RealVerified = false;
        RealBackedUp = false;
        RealSeedWords.Clear();
        // Height state belongs to the seed it was captured or typed for and resets with it;
        // otherwise a generation tip would leak into the import height field, or the reverse.
        _generatedRestoreHeight = 0;
        GeneratedRealAddress = null;
        RestoreHeightText = string.Empty;
        RestoreMode = 0;
        Error = string.Empty;
    }

    partial void OnCreateNewDuressChanged(bool value)
    {
        DuressMnemonic = string.Empty;
        DuressSeedOffset = string.Empty;
        DuressSeedGenerated = false;
        _duressRestoreHeight = 0;
        GeneratedDuressAddress = null;
        Error = string.Empty;
    }

    // ============================ seed generation ============================

    [RelayCommand]
    private async Task GenerateRealSeedAsync()
    {
        Error = string.Empty;
        Busy = true;
        int epoch = _seedEpoch;
        MoneroNetwork network = Network;
        try
        {
            GeneratedSeed seed = await GenerateSeedAsync();
            if (epoch != _seedEpoch)
            {
                Error = Network != network ? NetworkChangedWhileGenerating : string.Empty;
                return; // created for the previous network, or for a form that was scrubbed, so it is neither shown nor kept
            }

            string mnemonic = seed.Mnemonic;
            RealMnemonic = mnemonic;
            _generatedRestoreHeight = seed.RestoreHeight;
            GeneratedRealAddress = (mnemonic, seed.PrimaryAddress);
            RealSeedGenerated = true;
            RealVerified = false;
            RealBackedUp = false;
            PopulateSeedWords(mnemonic);
        }
        catch (OperationCanceledException) when (epoch != _seedEpoch)
        {
            // the screen was left (or scrubbed at a lock), its generation stopped, and there is
            // nothing to report
        }
        catch (Exception ex)
        {
            Error = "The seed could not be created: " + ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    [RelayCommand]
    private async Task GenerateDuressSeedAsync()
    {
        Error = string.Empty;
        Busy = true;
        int epoch = _seedEpoch;
        MoneroNetwork network = Network;
        try
        {
            GeneratedSeed seed = await GenerateSeedAsync();
            if (epoch != _seedEpoch)
            {
                Error = Network != network ? NetworkChangedWhileGenerating : string.Empty;
                return;
            }

            DuressMnemonic = seed.Mnemonic;
            _duressRestoreHeight = seed.RestoreHeight; // the tip of the decoy itself, not the height of the real wallet
            GeneratedDuressAddress = (seed.Mnemonic, seed.PrimaryAddress);
            DuressSeedGenerated = true;
        }
        catch (OperationCanceledException) when (epoch != _seedEpoch)
        {
            // the screen was left (or scrubbed at a lock), its generation stopped, and there is
            // nothing to report
        }
        catch (Exception ex)
        {
            Error = "The decoy seed could not be created: " + ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    private const string NetworkChangedWhileGenerating = "The network changed while the seed was being created. Create it again.";

    /// <summary>Counts network changes and departures from the screen; a seed whose generation began before one of them
    /// is discarded.</summary>
    private int _seedEpoch;

    /// <summary>Canceled when the screen is left or scrubbed, which stops a running generation and its backend. It is
    /// then replaced, because a scrubbed screen can stay visible.</summary>
    private CancellationTokenSource _leaving = new();

    /// <summary>Gets or sets what creates a seed instead of monero-wallet-rpc (network, node, cancel), for
    /// the checks.</summary>
    internal Func<MoneroNetwork, string, CancellationToken, Task<GeneratedSeed>>? GenerateSeedForCheck { get; set; }

    /// <summary>Creates a new seed with monero-wallet-rpc, in a backend that the app exit, or leaving this screen,
    /// stops.</summary>
    private Task<GeneratedSeed> GenerateSeedAsync()
    {
        MoneroNetwork network = Network;
        string daemon = DaemonAddress.Trim();
        if (GenerateSeedForCheck is { } generate)
        {
            return generate(network, daemon, _leaving.Token);
        }

        return AppServices.Instance.ScratchBackends.RunAsync(async ct =>
        {
            await using var svc = await AppServices.Instance.CreateHelperServiceAsync(daemon, ct);
            return await svc.GenerateNewWalletAsync(network, daemon, ct);
        }, _leaving.Token);
    }

    /// <summary>Returns the address generation produced for <paramref name="mnemonic"/>, or null when
    /// these words are not the generated ones.</summary>
    internal static string? GeneratedAddressFor((string mnemonic, string address)? generated, string mnemonic) =>
        generated is { } g && WalletCredentials.SameSeedWords(g.mnemonic, mnemonic) ? g.address : null;

    private void PopulateSeedWords(string mnemonic)
    {
        RealSeedWords.Clear();
        string[] words = mnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < words.Length; i++)
        {
            RealSeedWords.Add(new SeedWord(i + 1, words[i]));
        }
    }

    /// <summary>Opens the backup check overlay with three newly picked word positions.</summary>
    [RelayCommand]
    private void OpenVerify()
    {
        if (!RealSeedGenerated || RealMnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length < 3)
        {
            return;
        }

        SetupVerification(RealMnemonic);
        ShowVerifyOverlay = true;
    }

    [RelayCommand]
    private void CloseVerify() => ShowVerifyOverlay = false;

    private void SetupVerification(string mnemonic)
    {
        string[] words = mnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        // A cryptographic generator, because Random.Shared is not one and must not choose which
        // seed words the user types back.
        int[] order = Enumerable.Range(0, words.Length).ToArray();
        RandomNumberGenerator.Shuffle(order.AsSpan());
        int[] picks = order.Take(3).OrderBy(x => x).ToArray();

        _verifyIndices = picks;
        VerifyPrompt1 = $"Word #{picks[0] + 1}";
        VerifyPrompt2 = $"Word #{picks[1] + 1}";
        VerifyPrompt3 = $"Word #{picks[2] + 1}";
        VerifyInput1 = VerifyInput2 = VerifyInput3 = string.Empty;
        VerifyMessage = string.Empty;
    }

    [RelayCommand]
    private void VerifyRealSeed()
    {
        string[] words = RealMnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries);

        // The create form stays reachable by keyboard under this overlay. Changing the network or
        // the generate and import toggle clears RealMnemonic but leaves _verifyIndices filled, so
        // the indices may point past the now empty word list.
        if (_verifyIndices.Length != 3 || _verifyIndices.Any(i => i >= words.Length))
        {
            VerifyMessage = "The seed changed. Create it again before checking.";
            RealVerified = false;
            return;
        }

        bool ok =
            words[_verifyIndices[0]].Equals(VerifyInput1.Trim(), StringComparison.OrdinalIgnoreCase) &&
            words[_verifyIndices[1]].Equals(VerifyInput2.Trim(), StringComparison.OrdinalIgnoreCase) &&
            words[_verifyIndices[2]].Equals(VerifyInput3.Trim(), StringComparison.OrdinalIgnoreCase);

        RealVerified = ok;
        if (ok)
        {
            VerifyMessage = string.Empty;
            ShowVerifyOverlay = false; // success, so close the overlay
        }
        else
        {
            VerifyMessage = "At least one word is wrong. Look at your written backup.";
        }
    }

    /// <summary>Gets what saving the real wallet's backup is about: the text read once the place is chosen (null once the
    /// screen was left or the seed changed), and whether it is still the seed that was shown.</summary>
    private (Func<string?> Content, Func<bool> StillShown) RealBackup()
    {
        int epoch = _seedEpoch;
        string mnemonic = RealMnemonic;
        bool StillShown() => epoch == _seedEpoch && string.Equals(RealMnemonic, mnemonic, StringComparison.Ordinal);
        string? Content() => StillShown()
            ? BackupText(mnemonic, _generatedRestoreHeight, Network, needsPassphrase: RealPassphrase.Length > 0)
            : null;
        return (Content, StillShown);
    }

    [RelayCommand]
    private async Task DownloadRealBackupAsync()
    {
        if (SaveBackupHandler is null)
        {
            Error = string.Empty; // shows a closed callout again when the same text returns
            Error = "The save dialog is not available.";
            return;
        }

        if (string.IsNullOrWhiteSpace(RealMnemonic))
        {
            return; // no words to save (the form was cleared)
        }

        // The words are read once the place is chosen: a dialog left open while the screen was left (Settings, a lock,
        // sleep) or the seed changed writes nothing.
        (Func<string?> content, Func<bool> stillShown) = RealBackup();
        Backups.Begin(content, Network, () => MarkRealBackedUp(stillShown, encrypted: true)); // for Save encrypted instead
        (bool saved, string? problem) = await SaveBackupFileAsync(SaveBackupHandler, content);
        if (problem is not null)
        {
            Error = string.Empty; // shows a closed callout again when the same text returns
            Error = problem;
        }
        else if (saved)
        {
            MarkRealBackedUp(stillShown, encrypted: false);
        }
    }

    /// <summary>Opens the sheet that saves the real wallet's seed as an encrypted backup. Saving it counts as a backup, as
    /// the plain file does.</summary>
    [RelayCommand]
    private void SaveEncryptedBackup()
    {
        if (string.IsNullOrWhiteSpace(RealMnemonic))
        {
            return;
        }

        (Func<string?> content, Func<bool> stillShown) = RealBackup();
        Backups.Begin(content, Network, () => MarkRealBackedUp(stillShown, encrypted: true));
        Backups.OpenEncrypted();
    }

    private void MarkRealBackedUp(Func<bool> stillShown, bool encrypted)
    {
        if (!stillShown())
        {
            return;
        }

        RealBackedUp = true;
        BackupNotice = encrypted ? EncryptedBackupSavedText : "The backup file is saved. Keep it in a safe place, offline.";
        OnPropertyChanged(nameof(BackupNotice)); // saved again, so the note returns if it was closed
    }

    /// <summary>Said when an encrypted backup is saved.</summary>
    internal const string EncryptedBackupSavedText =
        "The encrypted backup is saved. It opens only with its passphrase, so keep the passphrase safe, apart from the file.";

    [RelayCommand]
    private async Task DownloadDuressBackupAsync()
    {
        if (SaveBackupHandler is null || string.IsNullOrWhiteSpace(DuressMnemonic))
        {
            return;
        }

        // The decoy backup records the generation height of the decoy, not of the real wallet. Its
        // suggested file name follows the same scheme as the real one, because a name must not
        // reveal a decoy.
        int epoch = _seedEpoch;
        string mnemonic = DuressMnemonic;
        string? Content() => epoch == _seedEpoch && string.Equals(DuressMnemonic, mnemonic, StringComparison.Ordinal)
            ? BackupText(mnemonic, _duressRestoreHeight, Network)
            : null;
        Backups.Begin(Content, Network, () => { }); // for Save encrypted instead; the decoy's backup is not checked off anywhere
        if ((await SaveBackupFileAsync(SaveBackupHandler, Content)).Problem is { } problem)
        {
            Error = string.Empty;
            Error = problem;
        }
    }

    /// <summary>Said when the backup file could not be written where the user chose.</summary>
    internal const string BackupNotSavedText =
        "The backup file could not be saved there. Choose another place: the drive may be full, read-only or unplugged.";

    /// <summary>Said when the backup file was not written because other accounts could have read it there.</summary>
    internal const string BackupNotPrivateText =
        "The backup file was not saved: other accounts on this computer could have read it there. Choose another place or file name.";

    /// <summary>Saves a seed backup through <paramref name="save"/>. Returns whether it was saved (false when the dialog
    /// was canceled) and, when writing failed or was refused, the text that says so, so the seed stays on screen and
    /// another place can be chosen instead of the failure ending the program. <paramref name="content"/> is read after
    /// the place is chosen, and null there means the screen was left meanwhile: nothing is written.</summary>
    internal static async Task<(bool Saved, string? Problem)> SaveBackupFileAsync(Func<Func<string?>, string, Task<bool>> save, Func<string?> content)
    {
        try
        {
            return (await save(content, SeedBackupFile.SuggestedName(DateTime.Now)), null);
        }
        catch (NotPrivateException)
        {
            return (false, BackupNotPrivateText);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return (false, BackupNotSavedText);
        }
    }

    internal static string BackupText(string mnemonic, ulong restoreHeight, MoneroNetwork network, bool needsPassphrase = false) =>
        SeedBackupText.Format(mnemonic, restoreHeight, network, needsPassphrase, DateTime.UtcNow);

    // ============================ vault creation ============================

    [RelayCommand]
    private async Task CreateAsync()
    {
        Error = string.Empty;

        // A repeated trigger is ignored while an address confirmation is pending, because the form
        // stays reachable by keyboard under the overlay. The overlay buttons drive the pending
        // seal.
        if (ShowAddressConfirm)
        {
            return;
        }

        if (!DaemonUrl.IsValid(DaemonAddress))
        {
            Error = "A node is an http(s) URL, for example http://127.0.0.1:18081.";
            return;
        }

        if (MainPassword.Length < 8)
        {
            Error = "The vault password needs at least 8 characters.";
            return;
        }

        if (PasswordStrength.Evaluate(MainPassword.Span).level < PasswordStrength.MinimumAccepted)
        {
            Error = "Choose a longer password rated Fair or better.";
            return;
        }

        // The same password typed twice through different input methods (a composed or a combining accent)
        // is the same password, so it is compared as the vault derives its key, in Unicode normalization
        // form C.
        if (!MainPassword.SameAs(MainPasswordConfirm))
        {
            Error = "The two passwords are different.";
            return;
        }

        // The duress password is typed twice as well, because a typo here would leave the decoy unopenable when
        // it is needed.
        if (EnableDuress && !DuressPassword.SameAs(DuressPasswordConfirm))
        {
            Error = "The two duress passwords are different.";
            return;
        }

        // Imported seeds are normalized first.
        if (!CreateNewReal)
        {
            RealMnemonic = NormalizeMnemonic(RealMnemonic);
        }

        if (EnableDuress && !CreateNewDuress)
        {
            DuressMnemonic = NormalizeMnemonic(DuressMnemonic);
        }

        // The real seed must be present and, when newly generated, backed up.
        if (CreateNewReal)
        {
            if (!RealSeedGenerated || string.IsNullOrWhiteSpace(RealMnemonic))
            {
                Error = "Create the seed first.";
                return;
            }

            if (!RealVerified && !RealBackedUp)
            {
                Error = "Check three words of your seed or save the backup file before you continue.";
                return;
            }

            if (PassphrasePolicy.PassphraseProblem(RealPassphrase, RealPassphraseConfirm) is { } passphraseProblem)
            {
                Error = passphraseProblem;
                return;
            }
        }
        else if (string.IsNullOrWhiteSpace(RealMnemonic))
        {
            Error = "Type the 25-word seed you already have.";
            return;
        }
        else if (SeedWordCount(RealMnemonic) is not (25 or 24 or 12) and var words)
        {
            // What the restore of monero-wallet-rpc accepts, said as Add wallet says it.
            Error = $"A Monero seed has 25 words; this one has {words}.";
            return;
        }
        else if (PassphrasePolicy.ImportOffsetProblem(RealSeedOffset) is { } offsetProblem)
        {
            Error = offsetProblem;
            return;
        }

        if (EnableDuress)
        {
            if (DuressPassword.Length < 8)
            {
                Error = "The duress password needs at least 8 characters.";
                return;
            }

            if (DuressPassword.SameAs(MainPassword))
            {
                Error = "The duress password has to differ from the vault password.";
                return;
            }

            if (PasswordStrength.Evaluate(DuressPassword.Span).level < PasswordStrength.MinimumAccepted)
            {
                Error = "Choose a longer duress password rated Fair or better.";
                return;
            }

            // The decoy follows the same origin rule as the real seed: in generate mode it must
            // really have been generated (so its height and origin state are consistent), not
            // merely typed into the text box.
            if (CreateNewDuress && !DuressSeedGenerated)
            {
                Error = "Create a decoy seed first.";
                return;
            }

            if (string.IsNullOrWhiteSpace(DuressMnemonic))
            {
                Error = "The duress wallet needs a decoy seed (create one or import one).";
                return;
            }

            if (!CreateNewDuress && SeedWordCount(DuressMnemonic) is not (25 or 24 or 12) and var decoyWords)
            {
                Error = $"A Monero seed has 25 words; the decoy seed has {decoyWords}.";
                return;
            }

            if (!CreateNewDuress && PassphrasePolicy.ImportOffsetProblem(DuressSeedOffset) is { } duressOffsetProblem)
            {
                Error = duressOffsetProblem;
                return;
            }

            // The same seed in both slots would let the decoy open the real funds and silently
            // defeat the duress design. VaultStore.Create enforces this as well; checking it here
            // gives a clearer message before any RPC work.
            if (WalletCredentials.SameSeedWords(DuressMnemonic, RealMnemonic))
            {
                Error = "The decoy seed has to differ from the seed of the real wallet.";
                return;
            }
        }

        Busy = true;
        try
        {
            ulong typedHeight = 0;
            if (!CreateNewReal && RestoreMode == 1 && !BlockHeight.TryParse(RestoreHeightText, out typedHeight))
            {
                Error = "Type the block height to scan from, for example 3150000.";
                return;
            }

            // Every validated form value and both password buffers are captured synchronously before the first
            // await, so nothing edited during the asynchronous tip and seed checks can change the sealed vault.
            MoneroNetwork network = Network;
            string daemonAddr = DaemonAddress.Trim();
            bool createNewReal = CreateNewReal;
            string realMnemonic = RealMnemonic.Trim();
            string realPassphrase = RealPassphrase;
            string realSeedOffset = RealSeedOffset;
            int restoreMode = RestoreMode;
            ulong genRealHeight = _generatedRestoreHeight;
            (string mnemonic, string address)? genRealAddr = GeneratedRealAddress;
            bool enableDuress = EnableDuress;
            bool createNewDuress = CreateNewDuress;
            string duressMnemonic = DuressMnemonic.Trim();
            string duressSeedOffset = DuressSeedOffset;
            bool wipeRealOnDuress = WipeRealOnDuress;
            ulong genDuressHeight = _duressRestoreHeight;
            (string mnemonic, string address)? genDuressAddr = GeneratedDuressAddress;

            CancellationToken leaving = _leaving.Token; // canceled by Leave; a network change is covered by the snapshot
            var passwordSnapshot = new PendingPasswords(MainPassword.Span, enableDuress ? DuressPassword.Span : default);
            bool snapshotTransferred = false;
            try
            {
                // Restore height rules, decided by the origin of each seed.
                //
                // A generated seed (real or decoy) scans the newest blocks only, from its own
                // generation tip. A new seed cannot have earlier history, so this is always correct
                // and avoids a full chain scan. When the node was unreachable at generation
                // (captured 0), the tip is asked again now, since a seed created blind still has no
                // history before this moment.
                //
                // An imported real seed uses the scan start the user picked. An imported decoy seed
                // always scans its full history, because it may hold funds older than anything on
                // this screen, and a decoy that hides its own balance is broken.
                //
                // One tip request serves the fallback, the from-now choice and a safety cap: the
                // captured height of a generated seed must never exceed the current chain tip
                // (wallet-rpc can estimate from the date above the real tip on test networks), or
                // funds would be skipped.
                bool needTip = createNewReal
                               || (!createNewReal && restoreMode is 1 or 2)
                               || (enableDuress && createNewDuress);
                (ulong tipNow, bool nodeSyncing) = needTip ? await GetTipHeightAsync(daemonAddr) : (0UL, false);
                if (leaving.IsCancellationRequested)
                {
                    Error = LeftWhileChecking; // the node can take seconds, and the check of a seed would start a backend with it now
                    return;
                }

                static ulong ClampToTip(ulong captured, ulong tip) => tip == 0 ? captured : Math.Min(captured, tip);

                // Newest blocks only never means the bare tip: the node claim is capped by the
                // clock-based chain estimate and reduced by a safety margin (RestoreHeights.ForNewSeed).
                ulong recentStart = tipNow == 0 ? 0 : RestoreHeights.ForNewSeed(tipNow, network, DateTimeOffset.UtcNow);

                ulong realRestore;
                if (createNewReal)
                {
                    realRestore = genRealHeight != 0 ? ClampToTip(genRealHeight, tipNow) : recentStart;
                }
                else
                {
                    realRestore = restoreMode switch
                    {
                        0 => 0UL,                                   // full history (safest for imports)
                        2 => recentStart,                           // from now (new seeds only)
                        _ => typedHeight,                           // from a specific block
                    };

                    // A mistyped restore height above the chain tip scans nothing: a zero balance, no
                    // error, and the user concludes the seed is wrong. It is caught while the tip is
                    // known.
                    if (restoreMode == 1 && tipNow > 0 && typedHeight > tipNow)
                    {
                        Error = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Restore height {typedHeight:N0} is past the current tip of the chain ({tipNow:N0}). Look for a typo.");
                        return;
                    }
                }

                // Without a tip from the node, an impossible typed height is refused by the clock-based
                // estimate, and any other must be acknowledged because it could not be compared with the
                // chain.
                if (!createNewReal && restoreMode == 1 && tipNow == 0)
                {
                    if (RestoreHeights.IsBeyondPlausibleTip(typedHeight, network, DateTimeOffset.UtcNow))
                    {
                        Error = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"Restore height {typedHeight:N0} is above any height the chain can have reached. Look for a typo, or check the network.");
                        return;
                    }

                    if (!_unverifiedHeightAccepted)
                    {
                        _unverifiedHeightAccepted = true;
                        Error = (nodeSyncing
                                    ? "The node is still syncing, so this restore height cannot be compared with the chain yet."
                                    : "The node is out of reach, so this restore height cannot be checked.")
                                + " A height past the real tip would show an empty wallet. Press Create the vault again to continue, or scan the full history.";
                        return;
                    }
                }

                var main = new WalletCredentials
                {
                    Network = network,
                    Mnemonic = realMnemonic,
                    // A generated seed carries only the passphrase chosen for it here (none by default), and
                    // an imported seed keeps exactly the offset the user entered; never the other way round.
                    SeedOffset = createNewReal ? PassphrasePolicy.ForNewSeed(realPassphrase) : PassphrasePolicy.ForSeed(wasGenerated: false, realSeedOffset),
                    RestoreHeight = realRestore,
                    DaemonAddress = daemonAddr,
                    EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
                };

                WalletCredentials? duress = null;
                if (enableDuress)
                {
                    // The decoy gets its own height, never that of the real wallet: a generated decoy
                    // scans from its own generation tip (capped at the current chain tip), and an
                    // imported decoy scans its full history so any existing funds are sure to appear.
                    ulong duressRestore = createNewDuress
                        ? (genDuressHeight != 0 ? ClampToTip(genDuressHeight, tipNow) : recentStart)
                        : 0UL;

                    duress = new WalletCredentials
                    {
                        Network = network,
                        Mnemonic = duressMnemonic,
                        SeedOffset = PassphrasePolicy.ForSeed(wasGenerated: createNewDuress, duressSeedOffset),
                        RestoreHeight = duressRestore,
                        DaemonAddress = daemonAddr,
                        EphemeralWalletPassword = Convert.ToHexString(VaultCipher.RandomBytes(24)),
                        WipeOtherSlotOnUnlock = wipeRealOnDuress,
                    };
                }

                // Imported seeds are checked by opening a wallet before they are sealed, so a typo
                // cannot produce an unopenable vault, and the derived primary address is captured to
                // show back. Generated seeds are known to be good, and their seed was shown and
                // backed up.
                string? realAddr = null;
                if (!createNewReal)
                {
                    (bool ok, realAddr) = await ValidateImportedSeedAddressAsync(main, "seed", leaving);
                    if (!ok)
                    {
                        return;
                    }
                }

                string? duressAddr = null;
                if (enableDuress && !createNewDuress)
                {
                    (bool ok, duressAddr) = await ValidateImportedSeedAddressAsync(duress!, "decoy seed", leaving);
                    if (!ok)
                    {
                        return;
                    }
                }

                // The screen was left (a lock, Settings) while the seeds were checked: the seeds and the passwords
                // captured before the wait are not kept for a confirmation nobody will see, and nothing is sealed.
                if (leaving.IsCancellationRequested)
                {
                    Error = LeftWhileChecking;
                    return;
                }

                // Every seed wallet is sealed with its primary address: an imported one has just been
                // derived, and a generated one came with the seed. Sealed without it, a decoy that is never
                // opened would show whoever opens it that nobody uses this profile, although the vault has
                // been used. A generated seed with a passphrase has a different address than generation
                // returned, and its first opening right after this records it (only the main wallet can
                // have one).
                main.Address = realAddr
                    ?? (main.SeedOffset.Length == 0 ? GeneratedAddressFor(genRealAddr, main.Mnemonic) : null)
                    ?? string.Empty;
                if (duress is not null)
                {
                    string? decoyAddress = duressAddr
                        ?? (duress.SeedOffset.Length == 0 ? GeneratedAddressFor(genDuressAddr, duress.Mnemonic) : null);
                    if (decoyAddress is null)
                    {
                        Error = "The address of the decoy seed was not recorded. Create the decoy seed again.";
                        return;
                    }

                    duress.Address = decoyAddress;
                }

                // A required stop for imports: a wrong seed or seed offset opens a valid but different,
                // empty wallet with no error. The derived addresses are shown back and the user must
                // confirm the match before sealing. Imports without monero-wallet-rpc never get here
                // (Validate returns false), and generated-only wallets have nothing to show back and
                // seal directly.
                if (realAddr is not null || duressAddr is not null)
                {
                    // The seal inputs are captured and the live password fields cleared. The second
                    // phase seals from this capture only, so nothing changed under the overlay can
                    // affect the result, and the passwords wait sealed in RAM rather than in the
                    // clear.
                    _pendingPasswords?.Dispose();
                    _pendingPasswords = passwordSnapshot;
                    snapshotTransferred = true;
                    _pendingMain = main;
                    _pendingDuress = duress;
                    ClearPasswords();

                    ConfirmRealAddress = realAddr ?? string.Empty;
                    ConfirmSeedHasNoChecksum = (realAddr is not null && SeedWordCount(main.Mnemonic) != 25)
                                               || (duressAddr is not null && duress is not null && SeedWordCount(duress.Mnemonic) != 25);
                    ConfirmDuressAddress = duressAddr ?? string.Empty;
                    ShowAddressConfirm = true;
                    return; // waits for ConfirmAddresses or CancelAddressConfirm
                }

                // A generated-only wallet has nothing to show back, so it seals directly from the password
                // capture taken before the await.
                (char[] mainChars, char[]? duressChars) = passwordSnapshot.OpenBoth();
                ClearPasswords();
                await SealVaultAsync(main, duress, mainChars, duressChars);
            }
            finally
            {
                if (!snapshotTransferred)
                {
                    passwordSnapshot.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            Xrypt.Engine.Logging.Log.Error("Vault creation failed", ex);
            Error = ex is IOException ? ex.Message : "The vault could not be created: " + ex.Message;
        }
        finally
        {
            Busy = false;
        }
    }

    private const string LeftWhileChecking = "Nothing was created, because the form was left while the seed was checked. Press Create again.";

    /// <summary>Seals the validated pending vault from the first-phase capture after the user
    /// confirmed that the shown address matches.</summary>
    [RelayCommand]
    private async Task ConfirmAddressesAsync()
    {
        ShowAddressConfirm = false;
        WalletCredentials? main = _pendingMain;
        WalletCredentials? duress = _pendingDuress;
        PendingPasswords? passwords = _pendingPasswords;

        // The password capture is handed to the seal, which zeroes what it receives; the key of the
        // capture itself is zeroed here. Sealing never happens with a missing password capture.
        _pendingPasswords = null;
        if (main is null || passwords is null)
        {
            passwords?.Dispose();
            _pendingMain = _pendingDuress = null;
            return; // nothing pending or the capture is lost, so do not seal
        }

        Busy = true;
        try
        {
            char[] mainChars;
            char[]? duressChars;
            using (passwords)
            {
                (mainChars, duressChars) = passwords.OpenBoth();
            }

            await SealVaultAsync(main, duress, mainChars, duressChars);
        }
        catch (Exception ex)
        {
            Xrypt.Engine.Logging.Log.Error("Vault creation failed", ex);
            Error = ex is IOException ? ex.Message : "The vault could not be created: " + ex.Message;
        }
        finally
        {
            Busy = false;
            _pendingMain = null;
            _pendingDuress = null;
            ConfirmRealAddress = ConfirmDuressAddress = string.Empty;
            ConfirmSeedHasNoChecksum = false;
        }
    }

    /// <summary>Stops without sealing because the address did not match. The seed fields stay as they
    /// are so the user can correct the seed or offset and try again; the password capture is
    /// wiped.</summary>
    [RelayCommand]
    private void CancelAddressConfirm()
    {
        ShowAddressConfirm = false;
        _pendingMain = null;
        _pendingDuress = null;
        _pendingPasswords?.Dispose();
        _pendingPasswords = null;
        ConfirmRealAddress = ConfirmDuressAddress = string.Empty;
        ConfirmSeedHasNoChecksum = false;
    }

    /// <summary>Seals the validated secrets into the vault and signals completion. This is the only path to
    /// VaultStore.Create, reached directly for generated-only wallets or after the address confirmation stop
    /// for imports. It consumes and zeroes the password character arrays.</summary>
    internal async Task SealVaultAsync(WalletCredentials main, WalletCredentials? duress, char[] mainChars, char[]? duressChars)
    {
        string vaultPath = VaultPathForCheck ?? AppServices.Instance.VaultPath;

        // Each key derivation ends with a collection that moves what is in use and leaves the old copy behind, so the texts stay
        // where they are until they are overwritten below.
        GCHandle[] inPlace = [.. new[] { main, duress }.OfType<WalletCredentials>()
            .SelectMany(w => new[] { w.Mnemonic, w.SeedOffset, w.EphemeralWalletPassword })
            .Select(text => GCHandle.Alloc(text, GCHandleType.Pinned))];
        Task writing = Task.Run(() =>
        {
            using var mainPw = PinnedSecret.FromPassword(mainChars); // FromPassword zeroes mainChars
            PinnedSecret? duressPw = duressChars is null ? null : PinnedSecret.FromPassword(duressChars);
            try
            {
                VaultStore.Create(vaultPath, mainPw, main, duressPw, duress);
            }
            finally
            {
                duressPw?.Dispose();
            }
        });
        Sealing = true;
        try
        {
            await writing;
        }
        finally
        {
            Sealing = false;
            foreach (GCHandle text in inPlace)
            {
                text.Free();
            }
        }

        Route.SaveWithTheVault(); // the route goes with the vault, chosen or left at the default

        // The seeds and offsets are wiped from the view model now that they are sealed in the
        // vault.
        RealMnemonic = DuressMnemonic = string.Empty;
        RealSeedOffset = DuressSeedOffset = string.Empty;
        RealPassphrase = RealPassphraseConfirm = string.Empty;
        RealSeedWords.Clear(); // the numbered word grid holds the full seed as well
        GeneratedRealAddress = GeneratedDuressAddress = null;
        main.WipeSecrets(); // nothing else reads them: the vault is written, and the screen shows them no longer
        duress?.WipeSecrets();
        Controls.SecretTextBox.ScrubEditBuffer(); // a typed or pasted seed is also in the text editing buffer
        Controls.DrawnText.ClearSoon(collect: true); // once this command has ended, which holds the texts it started from
        Xrypt.Engine.Logging.Log.Info("Vault created.");
        Created?.Invoke();
    }

    /// <summary>Checks an imported seed by opening it through monero-wallet-rpc and returns (true,
    /// primary address) so the caller can show the address at the required confirmation stop.
    /// Without the binary the import is refused, because a word count cannot catch a wrong seed or
    /// seed offset. Returns (false, null) and sets Error for an invalid seed or a missing
    /// binary. <paramref name="leaving"/> is the token of the attempt that asks, because <see cref="Leave"/> puts a new
    /// one in its place.</summary>
    internal async Task<(bool ok, string? address)> ValidateImportedSeedAddressAsync(WalletCredentials secrets, string what, CancellationToken leaving)
    {
        try
        {
            string address = await AppServices.Instance.ScratchBackends.RunAsync(async ct =>
            {
                await using var svc = await AppServices.Instance.CreateHelperServiceAsync(secrets.DaemonAddress, ct);
                return await svc.ValidateSeedOpensAsync(secrets, ct);
            }, leaving);
            return (true, address);
        }
        catch (OperationCanceledException) when (leaving.IsCancellationRequested)
        {
            return (false, null); // the screen was left, so there is nothing to say
        }
        catch (FileNotFoundException)
        {
            // The same rule as AddWalletViewModel: importing without the binary would skip the
            // address confirmation and seal a seed that was never opened.
            Error = "Importing a seed needs monero-wallet-rpc, so that the address of the wallet can be " +
                    "checked before sealing. Install it in Settings, Backend, then type your seed again.";
            return (false, null);
        }
        catch (Exception ex) when ((ex as TorNotReadyException ?? ex.InnerException as TorNotReadyException) is { } route)
        {
            // Nothing was asked, so nothing is known about the seed; the route stopped it.
            Error = AppServices.Instance.Settings.NeedsReview || route is NodeNeedsRouteException
                ? route.Message
                : $"Tor is not installed or connected yet, so the {what} cannot be checked. {route.Message}";
            return (false, null);
        }
        catch (MoneroProcessManager.BackendNotClosedException ex)
        {
            Error = ex.Message; // no backend started, so nothing is known about the seed
            return (false, null);
        }
        catch (Exception ex)
        {
            Error = $"That {what} does not look valid: {ex.Message}";
            return (false, null);
        }
    }

    internal Func<string, Task<(ulong Tip, bool NodeSyncing)>>? TipProbeForChecks { get; set; }

    /// <summary>Gets or sets where the vault is sealed instead (for the checks, whose profile must stay without
    /// one).</summary>
    internal string? VaultPathForCheck { get; set; }

    /// <summary>Returns the current node tip, or 0 (full scan) when the node is unreachable or still syncing,
    /// because its own height is then not the chain tip and a real restore height above it would be refused as a
    /// typo.</summary>
    internal async Task<(ulong Tip, bool NodeSyncing)> GetTipHeightAsync(string daemonAddress)
    {
        if (TipProbeForChecks is { } checkProbe)
        {
            return await checkProbe(daemonAddress);
        }

        try
        {
            DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(daemonAddress, await AppServices.Instance.GetNetworkProxyAsync(daemonAddress),
                NodeTrust.NotChecked); // any certificate will do for a height, as when the seed is made
            return probe.StillSyncing ? (0, true) : (probe.Height, false);
        }
        catch
        {
            return (0, false); // fall back to a full scan rather than silently skipping blocks
        }
    }

    private static string NormalizeMnemonic(string raw) =>
        string.Join(' ', (raw ?? string.Empty)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Replace('\t', ' ')
            .Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToLowerInvariant();
}

/// <summary>One numbered word in the seed display grid.</summary>
public sealed record SeedWord(int Number, string Word);
