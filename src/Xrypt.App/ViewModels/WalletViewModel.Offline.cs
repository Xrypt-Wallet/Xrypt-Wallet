using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.App.Controls;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>Saves and opens the files of offline signing where the user chooses. The view provides it.</summary>
internal interface IOfflineFiles
{
    /// <summary>Returns false when nothing was written, because the dialog was canceled or the wallet left the screen.</summary>
    Task<bool> SaveAsync(string suggestedName, string text);

    /// <summary>Returns the text of the chosen file, or null when the dialog was canceled.</summary>
    Task<string?> OpenAsync(string title);
}

/// <summary>
/// Tools, Offline signing. A watch-only wallet with a node exports its outputs, takes key images, prepares payments and
/// broadcasts them once signed; a full wallet opened without a connection makes key images, reviews payments and signs
/// them. Nothing here is written to the log, and no text says which profile a wallet belongs to.
/// </summary>
public sealed partial class WalletViewModel
{
    internal const string OfflineNodeText = "This wallet is open without a connection, so no node is contacted.";

    private const string OfflineSendText =
        "This wallet is open without a connection, so it cannot send. To sign a payment for a watch-only wallet, open Tools, Offline signing.";

    internal const string PaymentUncheckedText =
        "A payment may have left and is not checked yet. Look for it in History, then press I checked it.";

    private const string AlreadyPreparedText =
        "You already prepared a payment that this wallet has not sent. If you sign both, both can be paid.";

    private const string SameCoinsText =
        "You signed another payment with the same coins since you unlocked. The network accepts only one of them.";

    private const string PaysAgainText =
        "You signed a payment with the same recipients and amounts since you unlocked. If both are sent, you pay twice.";

    private const string AlreadySentText =
        "This wallet already recorded this payment. Sending it again cannot pay twice, because it spends the same coins.";

    private bool? _offlineForCheck;

    /// <summary>Gets whether this wallet was opened without a node (Settings, No connection).</summary>
    public bool IsOffline => _offlineForCheck ?? _wallet.IsOffline;

    /// <summary>Opens or closes the connection of a screen without a backend (for the checks).</summary>
    internal void OfflineForCheck(bool offline)
    {
        _offlineForCheck = offline;
        RouteName = offline ? "Offline" : RouteName;
        RaiseOffline();
        UpdateSyncStatus();
    }

    /// <summary>Gets whether this is the online half: a watch-only wallet with a node.</summary>
    public bool OfflineWatches => IsViewOnly && !IsOffline;

    /// <summary>Gets whether this is the signing half: a full wallet without a connection.</summary>
    public bool OfflineSigns => CanSpend && IsOffline;

    /// <summary>Gets whether the panel shows a payment that may have left. A full wallet answers it on its Send tab.</summary>
    public bool OfflineShowsCheck => IsViewOnly && SendNeedsCheck;

    /// <summary>Gets what has to change before this wallet can take part; empty when it can.</summary>
    public string OfflineNeeds => OfflineWatches || OfflineSigns ? string.Empty
        : IsViewOnly ? "This watch-only wallet needs a node to prepare and send payments. Choose a connection in Settings, then lock and unlock."
        : "To sign with this wallet, choose No connection in Settings on the computer that signs, then lock and unlock. " +
          "On the online computer, add this wallet as watch-only.";

    /// <summary>What was signed since the unlock. It outlasts the backend, which a new restore height or Retry restarts.</summary>
    private readonly SignedMemory _signed = new();

    internal OfflineSigning OfflineSigner => new(_wallet, _secrets.Network, _secrets.SavedAddresses, _signed);

    /// <summary>Starts over for a new backend: what was reviewed or not yet saved belonged to the one before.</summary>
    private void RaiseOffline()
    {
        CloseOffline();
        OnPropertyChanged(nameof(IsOffline));
        OnPropertyChanged(nameof(OfflineWatches));
        OnPropertyChanged(nameof(OfflineSigns));
        OnPropertyChanged(nameof(OfflineNeeds));
        OnPropertyChanged(nameof(BalanceLabel));
        OnPropertyChanged(nameof(BalanceIsQualified));
        RaiseNodeProtection();
    }

    private void CloseOffline()
    {
        OfflineSheet = null;
        OfflinePassword.Clear();
        _offlineFile = null;
        OnPropertyChanged(nameof(HasOfflineFile));
    }

    /// <summary>Gets or sets what asks for a place to save or a file to open; null while no view shows this wallet.</summary>
    internal IOfflineFiles? OfflineFiles { get; set; }

    /// <summary>Gets or sets what broadcasts a signed payment instead of the backend (for the checks).</summary>
    internal Func<SignedPayment, Task<string>>? BroadcastForCheck { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OfflineReady))]
    private bool _offlineBusy;

    /// <summary>Gets whether the buttons of the panel can be pressed.</summary>
    public bool OfflineReady => !OfflineBusy;

    [ObservableProperty] private string _offlineNotice = string.Empty;
    [ObservableProperty] private bool _offlineNoticeOk = true;

    private void SayOffline(string text, bool ok = true)
    {
        OfflineNoticeOk = ok;
        OfflineNotice = text;
    }

    /// <summary>Gets the review that is open, or null.</summary>
    [ObservableProperty] private OfflineSheetViewModel? _offlineSheet;

    partial void OnOfflineSheetChanged(OfflineSheetViewModel? oldValue, OfflineSheetViewModel? newValue) => oldValue?.Password.Clear();

    private void OpenSheet(OfflineSheetViewModel sheet, Func<Task> confirmed)
    {
        sheet.Confirmed += confirmed;
        sheet.Closed += () =>
        {
            if (ReferenceEquals(OfflineSheet, sheet))
            {
                OfflineSheet = null;
                SayOffline(string.Empty);
            }
        };
        OfflineSheet = sheet;
    }

    /// <summary>Runs one step at a time and shows how it ended. The errors of the engine name no key image or output.</summary>
    private async Task RunOfflineAsync(string doing, Func<CancellationToken, Task> step)
    {
        if (OfflineBusy || OfflineSheet is not null || Sending || ShowSendConfirm || Relaying || _disposed)
        {
            return;
        }

        if (!IsReady)
        {
            SayOffline("The wallet is not ready yet.", ok: false);
            return;
        }

        if (!_starting.IsCompleted)
        {
            SayOffline(RestartingText, ok: false); // a signed payment must not be on its way when the backend goes
            return;
        }

        OfflineBusy = true;
        SayOffline(doing);
        CancellationToken ct = _cts.Token;
        try
        {
            await step(ct);
        }
        catch (OperationCanceledException)
        {
            SayOffline(ct.IsCancellationRequested ? string.Empty : "The wallet backend took too long to answer.", ok: false);
        }
        catch (Exception ex)
        {
            SayOffline(Friendly(ex), ok: false);
        }
        finally
        {
            OfflineBusy = false;
        }
    }

    // ------------------------------------------------------------------ files

    /// <summary>The last file made and not saved yet, so a canceled dialog or a full disk does not lose a signed payment.</summary>
    private (string Kind, string Text, string Saved)? _offlineFile;

    public bool HasOfflineFile => _offlineFile is not null;

    /// <summary>Asks where to save <paramref name="text"/>. Until it is saved, <see cref="SaveOfflineFileCommand"/> offers it
    /// again. The name says the kind and the day, nothing about the wallet.</summary>
    private async Task SaveOfflineAsync(string kind, string text, string saved)
    {
        _offlineFile = (kind, text, saved);
        OnPropertyChanged(nameof(HasOfflineFile));
        await SavePendingAsync();
    }

    private async Task SavePendingAsync()
    {
        if (_offlineFile is not { } file)
        {
            return;
        }

        bool written = false;
        string problem = "The file is not saved yet.";
        try
        {
            written = OfflineFiles is { } files && await files.SaveAsync($"xrypt-{file.Kind}-{DateTime.Now:yyyyMMdd}.txt", file.Text);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problem = "The file could not be saved there. Choose another folder.";
        }

        if (_offlineFile != file)
        {
            return; // the wallet was closed or restarted while the dialog was open
        }

        if (!written)
        {
            SayOffline(problem, ok: false);
            return;
        }

        _offlineFile = null;
        _preparedUnsent |= file.Kind == PaymentToSign;
        OnPropertyChanged(nameof(HasOfflineFile));
        SayOffline(file.Saved);
    }

    [RelayCommand]
    private Task SaveOfflineFileAsync() => RunOfflineAsync("Saving the file…", _ => SavePendingAsync());

    /// <summary>Asks for a file and returns its text, or null when the dialog was canceled.</summary>
    private async Task<string?> OpenOfflineAsync(string title)
    {
        string? text;
        try
        {
            text = OfflineFiles is { } files ? await files.OpenAsync(title) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            SayOffline("The file could not be read.", ok: false);
            return null;
        }

        if (text is null)
        {
            SayOffline(string.Empty);
        }

        return _disposed ? null : text;
    }

    // ------------------------------------------------------------------ the watch-only wallet

    /// <summary>Gets whether key images can be imported: every one of them goes to the node, as for <see
    /// cref="CanRescanSpent"/>. The engine checks again who runs that node.</summary>
    public bool CanImportKeyImages => CanRescanSpent;

    [RelayCommand]
    private Task ExportOutputsAsync() => RunOfflineAsync("Exporting the outputs…", async ct =>
    {
        if (!IsSynced)
        {
            SayOffline("Wait until the wallet is synced, so the file holds every coin.", ok: false);
            return;
        }

        string file = await OfflineSigner.ExportOutputsAsync(ct);
        await SaveOfflineAsync("outputs", file, "The outputs are saved. Import the file on the computer that signs.");
    });

    [RelayCommand]
    private Task ImportKeyImagesAsync() => RunOfflineAsync("Importing key images…", async ct =>
    {
        if (await OpenOfflineAsync("Open key images") is not { } text)
        {
            return;
        }

        KeyImageImport import = await OfflineSigner.ImportKeyImagesAsync(text, ct);
        await SoftRefreshAsync();
        string found = HideBalances ? string.Empty : $" {XmrAmount.Format(import.Unspent)} XMR is unspent and {XmrAmount.Format(import.Spent)} XMR was spent.";
        SayOffline($"{import.Count.ToString("N0", Inv)} key images are imported.{found} Coins that arrive later need new key images.");
    });

    [ObservableProperty] private string _offlineAddress = string.Empty;
    [ObservableProperty] private string _offlineAmountText = string.Empty;

    /// <summary>Whether a prepared payment was saved and not broadcast from here since.</summary>
    private bool _preparedUnsent;

    private const string PaymentToSign = "payment-to-sign";

    [RelayCommand]
    private Task PreparePaymentAsync() => RunOfflineAsync("Preparing the payment…", async ct =>
    {
        if (SendNeedsCheck)
        {
            SayOffline(PaymentUncheckedText, ok: false);
            return;
        }

        if (WaitingForAddresses)
        {
            SayOffline(WaitForAddressesText, ok: false);
            return;
        }

        if (!IsSynced)
        {
            SayOffline("Wait until the wallet is synced, then prepare the payment.", ok: false);
            return;
        }

        // Captured before the first await, as for a send: the review shows these, not the fields.
        string address = OfflineAddress.Trim();
        string amountText = OfflineAmountText;
        if ((MoneroAddress.Problem(address, _secrets.Network) ?? MoneroAddress.ChecksumProblem(address, _secrets.Network)) is { } invalid)
        {
            SayOffline(invalid, ok: false);
            return;
        }

        if (!XmrAmount.TryParse(amountText, out decimal amount, out string? amountError))
        {
            SayOffline(amountError ?? "Type a valid amount.", ok: false);
            return;
        }

        UnsignedPayment prepared;
        Sending = true; // holds back everything that a payment being built holds back
        try
        {
            prepared = await OfflineSigner.PrepareAsync([(address, amount)], AccountIndex, 0, ct);
        }
        finally
        {
            Sending = false;
        }

        ShowPrepared(prepared, address);
        SayOffline(string.Empty);
    });

    internal void ShowPrepared(UnsignedPayment prepared, string address)
    {
        var to = new List<(string Address, ulong Amount)> { (address, prepared.Amount) };
        var sheet = new OfflineSheetViewModel(OfflineStep.Save, OfflineLines(to), prepared.Amount + prepared.Fee, prepared.Fee)
        {
            Warning = OfflineWarnings(to, prepared.Fee, _preparedUnsent ? AlreadyPreparedText : string.Empty),
            Lookalikes = OfflineLookalikes(to),
        };
        OpenSheet(sheet, async () =>
        {
            OfflineSheet = null;
            await SaveOfflineAsync(PaymentToSign, prepared.FileText, "The payment is saved and nothing was sent. Open the file on the computer that signs.");
        });
    }

    [RelayCommand]
    private Task OpenSignedAsync() => RunOfflineAsync("Opening the signed payment…", async ct =>
    {
        if (await OpenOfflineAsync("Open a signed payment") is not { } text)
        {
            return;
        }

        SignedPayment signed = await OfflineSigner.ReadSignedAsync(text, ct);
        ShowSigned(signed);
    });

    internal void ShowSigned(SignedPayment signed)
    {
        // A payment that may have left can be broadcast again itself, because it spends the same coins. Any other waits.
        List<string> marked = _secrets.Payments.Where(p => p.Value.NeedsCheck).Select(p => p.Key).ToList();
        if (marked.Any(id => id != signed.TxId) || (SendNeedsCheck && marked.Count == 0))
        {
            SayOffline(PaymentUncheckedText, ok: false);
            return;
        }

        var to = signed.Recipients.Select(r => (r.Address, r.Amount)).ToList();
        ulong total = to.Aggregate(signed.Fee, (sum, r) => checked(sum + r.Amount));
        var sheet = new OfflineSheetViewModel(OfflineStep.Broadcast, OfflineLines(to), total, signed.Fee)
        {
            Warning = OfflineWarnings(to, signed.Fee, _secrets.Payments.ContainsKey(signed.TxId) ? AlreadySentText : string.Empty),
            Lookalikes = OfflineLookalikes(to),
        };
        OpenSheet(sheet, () => BroadcastSignedAsync(signed));
        SayOffline(string.Empty);
    }

    /// <summary>Broadcasts under the rules of <see cref="ConfirmSendAsync"/>: the payment is in the vault, marked as needing a
    /// check, before anything leaves, and only a broadcast that returned clears the mark.</summary>
    private async Task BroadcastSignedAsync(SignedPayment signed)
    {
        if (Sending || Relaying)
        {
            return;
        }

        OfflineSheet = null;
        Sending = true;
        Relaying = true;
        var before = new Dictionary<string, SentPayment>(_secrets.Payments, StringComparer.Ordinal);
        try
        {
            if (await KeepPaymentsAsync([(signed.TxId, signed.TxKey, signed.Recipients.ToList())]) is { Kept: false } refused)
            {
                SayOffline(refused.Note, ok: false);
                return;
            }

            SayOffline("Sending the payment…");
            string sent = await (BroadcastForCheck?.Invoke(signed) ?? OfflineSigner.BroadcastAsync(signed, _cts.Token));
            if (sent != signed.TxId)
            {
                NeedsOfflineCheck($"The node took a payment with another transaction ID than the file names. Look for txid {sent} in History before you send again.");
                return;
            }

            await SettleAsync([signed.TxId]);
            _preparedUnsent = false;
            SendResult = string.Empty; // the warning of an earlier try of this payment is answered
            SayOffline($"The payment is sent. Its txid is {signed.TxId}. Confirmation takes about 2 minutes.");
            LastTxId = signed.TxId;
            LastTxKey = signed.TxKey;
            HasLastTx = true;
            OfflineAddress = OfflineAmountText = string.Empty;
            await SoftRefreshAsync();
        }
        catch (OfflineSigningException ex) when (ex.Problem == OfflineProblem.Damaged)
        {
            // The backend could not read the payment, so it asked the node for nothing. An earlier mark comes back as it was.
            _secrets.Payments = before;
            await SaveProfileAsync();
            SayOffline("Nothing was sent. " + ex.Message, ok: false);
        }
        catch (Exception ex)
        {
            string why = ex is OperationCanceledException ? "The send was cut off." : Friendly(ex);
            NeedsOfflineCheck($"{why} The payment may or may not have reached the network. Look for txid {signed.TxId} in History. You can open the same file and send it again.");
        }
        finally
        {
            if (Relaying)
            {
                await SettleAsync([]); // not certainly broadcast, so its mark stays
            }

            Sending = false;
        }
    }

    private void NeedsOfflineCheck(string text)
    {
        SendResult = text;
        SendResultDetail = string.Empty;
        SendOutcome = SendOutcome.NeedsCheck;
        SayOffline(string.Empty); // the callout above the panel says it
    }

    // ------------------------------------------------------------------ the signing wallet

    /// <summary>Gets the vault password typed to export key images.</summary>
    public SecretText OfflinePassword { get; } = new();

    [RelayCommand]
    private Task ImportOutputsAsync() => RunOfflineAsync("Importing the outputs…", async ct =>
    {
        if (await OpenOfflineAsync("Open outputs") is not { } text)
        {
            return;
        }

        int known = await OfflineSigner.ImportOutputsAsync(text, ct);
        await SoftRefreshAsync();
        SayOffline($"{known.ToString("N0", Inv)} outputs are imported. Now export the key images.");
    });

    /// <summary>Exports the key images after the vault password: together they tell anyone who has them which coins of this
    /// wallet are spent, now and later.</summary>
    [RelayCommand]
    private Task ExportKeyImagesAsync() => RunOfflineAsync("Making the key images…", async ct =>
    {
        if (await OfflinePasswordProblemAsync(OfflinePassword, "Type your password to export the key images.") is { } problem)
        {
            SayOffline(problem, ok: false);
            return;
        }

        string file = await OfflineSigner.ExportKeyImagesAsync(ct);
        await SaveOfflineAsync("key-images", file, "The key images are saved. Import the file into the watch-only wallet.");
    });

    /// <summary>Returns why the typed password is refused, or null when it is right. The field is emptied either way.</summary>
    private async Task<string?> OfflinePasswordProblemAsync(SecretText typed, string empty)
    {
        if (typed.IsEmpty)
        {
            return empty;
        }

        char[] password = typed.ToPinnedArray();
        typed.Clear();
        PasswordCheck check = await _profile.CheckPasswordAsync(password);
        return check.IsRight ? null : WrongPasswords.Refusal("Wrong password.", check);
    }

    [RelayCommand]
    private Task OpenUnsignedAsync() => RunOfflineAsync("Opening the payment…", async ct =>
    {
        if (await OpenOfflineAsync("Open a payment to sign") is not { } text)
        {
            return;
        }

        ShowReview(await OfflineSigner.ReviewAsync(text, ct));
    });

    /// <summary>Shows what this wallet decoded from the payment. What the other computer says about it is not in the file.</summary>
    internal void ShowReview(PaymentReview review)
    {
        var to = review.Recipients.Select(r => (r.Address, r.Amount)).ToList();
        List<ConfirmLine> lines = OfflineLines(to, i => review.Recipients[i] switch
        {
            { IsForeignChange: true, IsOwn: true } => "Change to an address of this wallet that Xrypt does not use for change here",
            { IsForeignChange: true } => "Change to an address that is not yours",
            { IsOwn: true } => "Address of this wallet",
            _ => null,
        });
        string repeated = review.Repeated switch
        {
            RepeatedPayment.SameCoins => SameCoinsText,
            RepeatedPayment.PaysAgain => PaysAgainText,
            _ => string.Empty,
        };
        var sheet = new OfflineSheetViewModel(OfflineStep.Sign, lines, review.Total, review.Fee)
        {
            ChangeText = OfflineSheetViewModel.Xmr(review.Change),
            ChangeLabel = review.ChangeAccount == 0 ? OfflineSheetViewModel.ChangeToThisWallet
                : $"Change back to {new AccountChoice(review.ChangeAccount, AccountLabel(review.ChangeAccount)).Name}",
            UnlockText = review.UnlockTime == 0 ? string.Empty : UnlockTimeText(review.UnlockTime),
            PaymentIdText = review.PaymentId.Trim('0').Length == 0 ? string.Empty : review.PaymentId,
            Refusal = review.Refusal,
            Warning = OfflineWarnings(to, review.Fee, repeated),
            Lookalikes = OfflineLookalikes(to),
        };
        OpenSheet(sheet, () => SignReviewedAsync(sheet, review));
        SayOffline(string.Empty);
    }

    /// <summary>Monero reads an unlock time below 500,000,000 as a block height and anything else as seconds since 1970.</summary>
    internal static string UnlockTimeText(ulong unlock) =>
        unlock < 500_000_000 ? $"Block {unlock.ToString("N0", Inv)}"
        : unlock <= (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds((long)unlock).ToString("yyyy-MM-dd HH:mm 'UTC'", Inv)
        : "Never";

    private async Task SignReviewedAsync(OfflineSheetViewModel sheet, PaymentReview review)
    {
        if (await OfflinePasswordProblemAsync(sheet.Password, "Type your password to sign.") is { } problem)
        {
            sheet.Problem = problem;
            return;
        }

        if (!ReferenceEquals(OfflineSheet, sheet) || _disposed)
        {
            return; // locked or restarted while the password was checked
        }

        string file;
        try
        {
            file = await OfflineSigner.SignAsync(review, _cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            sheet.Problem = Friendly(ex);
            return;
        }

        OfflineSheet = null;
        await SaveOfflineAsync("signed-payment", file, "The payment is signed and saved. It is sent only when the watch-only wallet opens this file and sends it.");
    }

    // ------------------------------------------------------------------ what every review shows

    private List<ConfirmLine> OfflineLines(IReadOnlyList<(string Address, ulong Amount)> to, Func<int, string?>? name = null) =>
        to.Select((r, i) =>
        {
            string? own = name?.Invoke(i);
            return new ConfirmLine(own ?? Who(r.Address), r.Address, OfflineSheetViewModel.Xmr(r.Amount),
                IsContact: own is null && _profile.ContactNameFor(r.Address) is not null, Number: to.Count > 1 ? i + 1 : 0);
        }).ToList();

    private string OfflineWarnings(IReadOnlyList<(string Address, ulong Amount)> to, ulong fee, string first)
    {
        decimal paid = to.Sum(r => MoneroRpcClient.AtomicToXmr(r.Amount));
        string[] all = [first, LookalikeWarningFor(to.Select(r => r.Address).ToList()), FeeWarning(MoneroRpcClient.AtomicToXmr(fee), paid)];
        return string.Join("\n", all.Where(w => w.Length > 0));
    }

    private List<LookalikeComparison> OfflineLookalikes(IReadOnlyList<(string Address, ulong Amount)> to) =>
        to.Select((r, i) => LookalikeComparisonOf(r.Address, to.Count > 1 ? $"Recipient {i + 1}" : string.Empty)).OfType<LookalikeComparison>().ToList();
}
