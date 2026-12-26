using System.Runtime.CompilerServices;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>What a secure wallet was opened with, for the duration of the session: the keys the user typed (passed to
/// wallet-rpc once, then zeroed), the files read from the folder the user picked (if any), and that folder, to which
/// the files return on close. None of it is stored, and the vault knows nothing about the wallet.</summary>
public sealed class SecureWalletSession : IDisposable
{
    private EnteredKeys? _keys;
    private WalletFiles? _kept;

    public SecureWalletSession(EnteredKeys keys, WalletFiles? kept, string? folder, string fileName, string parentName)
    {
        _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        _kept = kept;
        Folder = folder;
        FileName = fileName;
        ParentName = parentName;
    }

    /// <summary>Gets the folder that keeps its files between openings, or null when they live only in the session
    /// folder.</summary>
    public string? Folder { get; }

    /// <summary>Gets the name of its files in <see cref="Folder"/>, as typed by the user.</summary>
    public string FileName { get; }

    /// <summary>Gets the wallet whose seed words it is derived from.</summary>
    public string ParentName { get; }

    public bool KeepsFiles => Folder is not null;

    /// <summary>Takes the keys for the single opening they serve; the caller disposes
    /// them.</summary>
    internal EnteredKeys? TakeKeys() => Interlocked.Exchange(ref _keys, null);

    /// <summary>Takes the files read from the folder for the single opening they serve; the caller disposes
    /// them.</summary>
    internal WalletFiles? TakeKept() => Interlocked.Exchange(ref _kept, null);

    public void Dispose()
    {
        TakeKeys()?.Dispose();
        TakeKept()?.Dispose();
    }
}

/// <summary>The screen of a secure wallet. It matches any other wallet screen, except that nothing it does is saved in
/// the vault (labels, notes, accounts, frozen coins and payment records last for the session), it never reaches the
/// Browser link, and it cannot restart without its passphrase.</summary>
public sealed partial class WalletViewModel
{
    private SecureWalletSession? _secure;

    /// <summary>Its files between their take from the backend and their write to the folder. It records whether they
    /// were kept or given up, and lets one close, retry, discard or lock run at a time.</summary>
    private readonly HeldWalletFiles _secureFiles = new();

    /// <summary>Whether the user was warned that one of its payments still waits to be checked, so the next Close
    /// closes.</summary>
    private bool _secureCloseWarned;

    /// <summary>Gets whether writing its files to the folder failed at a close; it stays open, and Manage offers to
    /// close it without them.</summary>
    [ObservableProperty] private bool _secureKeepFailed;

    /// <summary>Creates the screen of a secure wallet, without a backend when <paramref name="startBackend"/> is false
    /// (previews and checks).</summary>
    internal static WalletViewModel ForSecure(ProfileViewModel profile, WalletCredentials secrets, SecureWalletSession secure, bool startBackend = true) =>
        new(profile, secrets, startBackend, secure ?? throw new ArgumentNullException(nameof(secure)));

    /// <summary>The secure wallets of each profile that write files to a folder, from their opening until that is done. Kept
    /// apart by profile, so that one never learns what another opened.</summary>
    private static readonly ConditionalWeakTable<ProfileViewModel, List<SecureWalletSession>> FolderHolders = new();

    private void HoldSecureFolder()
    {
        if (_secure is { KeepsFiles: true } secure)
        {
            FolderHolders.GetOrCreateValue(_profile).Add(secure);
        }
    }

    private void ReleaseSecureFolder()
    {
        if (_secure is { KeepsFiles: true } secure && FolderHolders.TryGetValue(_profile, out List<SecureWalletSession>? holders))
        {
            holders.Remove(secure);
        }
    }

    /// <summary>Returns the folder and the file name of every secure wallet of <paramref name="profile"/> that still writes its
    /// files there. Two of them with one place would write over each other's files.</summary>
    internal static List<(string Folder, string FileName)> SecureFilePlaces(ProfileViewModel profile) =>
        FolderHolders.TryGetValue(profile, out List<SecureWalletSession>? holders) ? holders.Select(s => (s.Folder!, s.FileName)).ToList() : [];

    /// <summary>Gets whether this is a secure wallet, open for this session only.</summary>
    public bool IsSecureWallet => _secure is not null;

    /// <summary>Gets whether a secure wallet can be derived from this wallet, because it has seed words
    /// (Manage, Accounts).</summary>
    public bool CanMakeSecureWallet => _secure is null && _secrets.Kind == WalletKind.Seed && _secrets.Mnemonic.Length > 0;

    /// <summary>Gets whether this is a stored wallet without seed words, in which case Manage explains that no
    /// secure wallet can come from it.</summary>
    public bool CantMakeSecureWallet => _secure is null && !CanMakeSecureWallet;

    public string NoSecureWalletText => _secrets.Kind == WalletKind.ViewOnly
        ? "This wallet is watch-only and has no seed, so no secure wallet can come from it."
        : "This wallet was added from its keys, so Xrypt holds no seed words for it and no secure wallet can come from it.";

    /// <summary>Gets the text Manage shows for a secure wallet instead of its sections, including what lasts and what
    /// does not.</summary>
    public string SecureManageText => _secure is { } s
        ? $"Open for this session only. The seed of “{s.ParentName}” plus its passphrase is its backup: Xrypt stores neither the passphrase nor anything else of this wallet. "
          + (s.KeepsFiles
              ? "When it closes or locks, its files (frozen coins and payment proofs included) return to the folder you picked. Sleep ends it first, so the folder then keeps its earlier state."
              : "Labels, notes, accounts, frozen coins, payments to check and payment proofs made here disappear when it closes, and on each opening new addresses begin again at its first subaddress.")
        : string.Empty;

    [RelayCommand]
    private void OpenSecureWallet()
    {
        CloseManage();
        _profile.RequestSecureWallet();
    }

    /// <summary>Closes the wallet. It refuses while one of its payments is being confirmed or sent (the result would be
    /// lost with the backend), asks once more after warning that a payment still needs checking, and closes only once
    /// its files are back in the picked folder, if there is one. When that write fails the wallet stays open, and
    /// Manage offers to close it without them.</summary>
    [RelayCommand]
    private async Task CloseSecureWalletAsync()
    {
        if (Sending || Relaying || ShowSendConfirm)
        {
            Notice("A payment from this wallet is being confirmed or sent. Close it after that finishes.", error: true);
            return;
        }

        if (!_secureCloseWarned && _secrets.Payments.Values.Any(p => p.NeedsCheck))
        {
            _secureCloseWarned = true;
            Notice("A payment from this wallet may have left and is not checked yet. Check it in History first, because nothing of it is kept here after closing. Press Close this secure wallet again to close it anyway.", error: true);
            return;
        }

        if (await KeepSecureFilesAsync() is { } problem)
        {
            SecureKeepFailed = true;
            Notice(problem + (_secureTakeFailed
                ? " It is still open: close it again to read its files once more, or close it and do not keep its files."
                : " It is still open: check the folder (a drive that was unplugged, for example), then close it again, or close it and do not keep its files."), error: true);
            return;
        }

        CloseManage();
        await _profile.CloseSessionWalletAsync(WalletId);
    }

    /// <summary>Closes it anyway after a failed write to its folder; the folder keeps its earlier content.</summary>
    [RelayCommand]
    private async Task CloseSecureWalletWithoutFilesAsync()
    {
        if (Sending || Relaying || ShowSendConfirm)
        {
            Notice("A payment from this wallet is being confirmed or sent. Close it after that finishes.", error: true);
            return;
        }

        await _secureFiles.DropAsync(); // waits for a write in progress, then zeroes the files held for a retry
        CloseManage();
        await _profile.CloseSessionWalletAsync(WalletId);
    }

    /// <summary>Gets whether its close has handled its files (kept, or the failure reported), so the screen going away
    /// does not try again.</summary>
    internal void ForgoSecureFiles() => _secureFiles.Forgo();

    /// <summary>Gets or sets what supplies the files of this backend in place of the backend (for
    /// the checks).</summary>
    internal Func<Task<WalletFiles?>>? TakeFilesForCheck { get; set; }

    /// <summary>Gets whether a coin refresh thaws coins the backend holds frozen but the list does not name. A stored
    /// wallet uses the vault list (see <see cref="RefreshCoinsAsync"/>); a secure wallet has none, and its kept files
    /// carry the wallet-rpc frozen flags, which must stay.</summary>
    internal bool ThawsUnlistedCoins => CanSpend && _secure is null;

    /// <summary>Adds the coins the backend holds frozen for a secure wallet (kept with its files) to the session list,
    /// so the app counts and refreezes them as it does for a stored wallet.</summary>
    internal static void NoteBackendFreezes(List<string> frozen, IEnumerable<OwnedOutput> coins)
    {
        foreach (OwnedOutput coin in coins)
        {
            if (coin.Frozen && coin.KeyImage.Length == 64 && coin.KeyImage.All(Uri.IsHexDigit) && !frozen.Contains(coin.KeyImage))
            {
                frozen.Add(coin.KeyImage);
            }
        }
    }

    /// <summary>The single path for every change a wallet screen saves. A secure wallet keeps its changes in memory
    /// and the vault is not written at all for it, because any write, even of the same profile, changes the
    /// file.</summary>
    private Task<string?> SaveProfileAsync() =>
        _secure is not null ? Task.FromResult<string?>(null) : SaveForCheck?.Invoke() ?? _profile.SaveAsync();

    /// <summary>Gets or sets what a save of a stored wallet change does instead (for the checks, since a preview has no
    /// vault).</summary>
    internal Func<Task<string?>>? SaveForCheck { get; set; }

    /// <summary>Returns the files to resume from: those from its folder for a secure wallet, never those of
    /// the sync cache.</summary>
    private Task<WalletFiles?> ResumeFilesAsync() =>
        _secure is { } secure ? Task.FromResult(secure.TakeKept()) : _profile.KeptFilesAsync(_secrets);

    /// <summary>The keys of a secure wallet serve a single opening, and another one needs the passphrase typed again,
    /// so it has no Retry.</summary>
    internal const string SecureRetryText = "Close it in Manage, then open it again with its passphrase.";

    private async Task OpenBackendAsync(WalletFiles? resume, CancellationToken ct)
    {
        if (_secure is null)
        {
            await _wallet.OpenAsync(_secrets, resume, ct);
            return;
        }

        using EnteredKeys keys = _secure.TakeKeys() ?? throw new InvalidOperationException("Its passphrase is not held anymore.");
        await _wallet.OpenAsync(_secrets, resume, keys, ct);
    }

    /// <summary>Returns the files of a secure wallet to the picked folder, once. Returns null when that succeeded or
    /// there was nothing to return, otherwise the message for the user. Calls wait for each other, so a lock during a
    /// close never zeroes files a write is still reading. Nothing is logged, because the log is shared by both
    /// profiles and must not show that a secure wallet was open. A lock gives the write a <paramref name="limit"/>, since a
    /// drive that stops answering would otherwise hold back the vault key from being zeroed.</summary>
    internal async Task<string?> KeepSecureFilesAsync(TimeSpan? limit = null)
    {
        if (_secure is not { Folder: { } folder } secure)
        {
            return null;
        }

        bool isCheck = TakeFilesForCheck is not null;
        (KeepOutcome outcome, Exception? failure) = await _secureFiles.KeepAsync(
            TakeFilesForCheck ?? TakeSecureFilesAsync,
            files => (WriteFilesForCheck ?? KeptWalletFiles.Write)(folder, secure.FileName, files),
            isHeld: !isCheck, limit);
        _secureTakeFailed = outcome == KeepOutcome.TakeFailed;
        return outcome switch
        {
            // Whatever failed, it never blocks the close or the lock and never reaches the log.
            KeepOutcome.TakeFailed => $"The files of secure wallet “{secure.FileName}” could not be read from monero-wallet-rpc ({failure!.GetType().Name}), so they were not saved in the folder you picked: it scans again next time it opens (its funds are safe).",
            KeepOutcome.WriteFailed when _secureFiles.IsLate => $"The files of secure wallet “{secure.FileName}” were not saved in time ({KeptWalletFiles.WriteFailureText(failure!)}). If they are not in the folder you picked, it scans again next time it opens (its funds are safe).",
            KeepOutcome.WriteFailed => $"The files of secure wallet “{secure.FileName}” could not be saved in the folder you picked ({KeptWalletFiles.WriteFailureText(failure!)}): it scans again next time it opens (its funds are safe).",
            _ => null,
        };
    }

    /// <summary>Gets or sets how long a lock waits for the write of a secure wallet's files instead of <see
    /// cref="TakeFilesTimeout"/>, the limit for taking them (for the checks).</summary>
    internal TimeSpan? WriteLimitForCheck { get; set; }

    /// <summary>Gets or sets what writes the files of a secure wallet instead (for the checks).</summary>
    internal Action<string, string, WalletFiles>? WriteFilesForCheck { get; set; }

    /// <summary>Takes the files from the backend, which closes the wallet there, or returns null when it never opened
    /// or its backend is gone (ended by sleep); the folder then keeps its earlier content.</summary>
    private async Task<WalletFiles?> TakeSecureFilesAsync()
    {
        if (!_wallet.IsOpen)
        {
            if (!_disposed)
            {
                return null;
            }

            WalletFiles? held = _resume; // a restart that the lock interrupted took them already
            _resume = null;
            return held;
        }

        IsReady = false;
        return await TakeBackendFilesAsync();
    }

    /// <summary>Whether the last attempt failed to read the files from the backend, rather than to write them, so the
    /// notice says what a second Close does.</summary>
    private bool _secureTakeFailed;

    /// <summary>Shown after a payment from a secure wallet whose files are kept nowhere: its proof key disappears
    /// when it closes.</summary>
    private string SecureProofNote => _secure is { KeepsFiles: false }
        ? " Its proof key exists only while this secure wallet is open: copy it from History (open the payment, then Prove this payment) in case you need it."
        : string.Empty;
}
