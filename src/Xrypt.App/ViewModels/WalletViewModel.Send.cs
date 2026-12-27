using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>An additional recipient of the same transaction; the main form is the first one.</summary>
public sealed partial class RecipientRow : ObservableObject
{
    public RecipientRow(int number, ProfileViewModel profile)
    {
        Number = number;
        Profile = profile;
    }

    /// <summary>Gets the contacts for the picker, bound from the row itself so it never waits on the visual
    /// tree.</summary>
    public ProfileViewModel Profile { get; }

    /// <summary>Gets the recipient number: 2, 3 and so on (the main form is recipient 1).</summary>
    public int Number { get; set; }

    public string Title => $"Recipient {Number}";

    [ObservableProperty] private string _address = string.Empty;
    [ObservableProperty] private string _amountText = string.Empty;
    [ObservableProperty] private string _amountPreview = string.Empty;
    [ObservableProperty] private bool _amountPreviewIsError;

    /// <summary>Gets or sets the contact picked from the address book, which fills the
    /// address.</summary>
    [ObservableProperty] private ContactRow? _contact;

    /// <summary>Gets the contact this row pays: picked, with the address unchanged since. It is kept
    /// separately from the picker selection, which a picker drops when the contact list moves the
    /// item.</summary>
    private ContactRow? _payee;

    partial void OnContactChanged(ContactRow? value)
    {
        if (value is not null)
        {
            _payee = value;
            Address = value.Address;
        }
    }

    partial void OnAddressChanged(string value)
    {
        if (_payee is { } payee && payee.Address != value.Trim())
        {
            _payee = null; // edited away from the picked contact
            Contact = null;
        }

        RefreshWarnings();
    }

    /// <summary>Gets the name of the saved contact the typed address belongs to, as below the address of the first
    /// recipient; empty when it belongs to nobody.</summary>
    public string ContactName => Profile.ContactNameFor(Address) ?? string.Empty;

    /// <summary>Gets the address the row holds, for the line with its first and last characters; empty while it is not
    /// an address.</summary>
    public string CheckedAddress => MoneroAddress.AddressIn(Address) ?? string.Empty;

    /// <summary>Gets or sets how the form finds the known address this one resembles (set when the row joins the
    /// form).</summary>
    internal Func<string, LookalikeComparison?>? LookalikeOf { get; set; }

    /// <summary>Gets this address next to the known one it resembles, or nothing.</summary>
    public IReadOnlyList<LookalikeComparison> Comparisons => LookalikeOf?.Invoke(Address) is { } found ? [found] : [];

    public bool HasComparison => Comparisons.Count > 0;

    /// <summary>Updates the names and warnings, which follow the address, the contacts and the addresses the wallet
    /// knows.</summary>
    internal void RefreshWarnings()
    {
        OnPropertyChanged(nameof(ContactName));
        OnPropertyChanged(nameof(CheckedAddress));
        OnPropertyChanged(nameof(Comparisons));
        OnPropertyChanged(nameof(HasComparison));
    }

    /// <summary>Follows a contact that was edited or deleted, or lets it go.</summary>
    internal void OnContactChanged(ContactRow row, bool removed)
    {
        if (!ReferenceEquals(_payee, row))
        {
            return;
        }

        if (removed)
        {
            _payee = null; // the address stays as it was
            Contact = null;
        }
        else
        {
            Address = row.Address;
            Contact = row;
        }
    }

    partial void OnAmountTextChanged(string value)
    {
        (AmountPreview, AmountPreviewIsError) = WalletViewModel.PreviewAmount(value);
    }

    internal void Renumber(int number)
    {
        Number = number;
        OnPropertyChanged(nameof(Number));
        OnPropertyChanged(nameof(Title));
    }
}

/// <summary>One line of the send confirmation: who receives how much. <paramref name="IsContact"/> is set when
/// <paramref name="Who"/> is the name of a saved contact (shown as a badge, never as plain text a request could imitate);
/// <paramref name="Number"/> is the recipient number when there are several.</summary>
public sealed record ConfirmLine(string Who, string Address, string Amount, bool IsContact = false, int Number = 0)
{
    /// <summary>Gets the saved contact's name, or nothing when the recipient is not a saved contact.</summary>
    public string ContactName => IsContact ? Who : string.Empty;

    private string Label => Number > 0 ? $"Recipient {Number}" : "Recipient";

    /// <summary>Gets what a screen reader says for the address: in full, in groups of four.</summary>
    public string SpokenAddress => $"{Label} address: {ReviewText.InGroupsOfFour(Address)}";

    /// <summary>Gets what a screen reader says for the amount of this recipient.</summary>
    public string SpokenAmount => $"{Label} amount: {Amount}";
}

/// <summary>An address that starts and ends like a known one, placed next to it so the differing characters are
/// visible.</summary> <param name="Heading">Which recipient it is when a payment has several ("Recipient 2"); empty for
/// a single one.</param> <param name="KnownLabel">The owner of the known address ("Carol's address").</param>
public sealed record LookalikeComparison(string Heading, string KnownLabel, string Known, string Candidate)
{
    public bool HasHeading => Heading.Length > 0;
}

public sealed partial class WalletViewModel
{
    // ------------------------------------------------------------------ the form

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SendContactName))]
    [NotifyPropertyChangedFor(nameof(SendAddressLookalike))]
    [NotifyPropertyChangedFor(nameof(SendAddressChecked))]
    private string _sendAddress = string.Empty;

    /// <summary>Gets the address the form holds (also the one inside a pasted payment link), shown by its first and
    /// last characters below the field; empty while the text is not an address.</summary>
    public string SendAddressChecked => MoneroAddress.AddressIn(SendAddress) ?? string.Empty;

    /// <summary>Gets or sets the amount exactly as typed. It is parsed by <see cref="XmrAmount"/>
    /// independently of culture and never bound as a number, because culture-aware conversion would
    /// read "0,25" as 25 XMR.</summary>
    [ObservableProperty] private string _sendAmountText = string.Empty;

    /// <summary>Gets how the typed amount is understood, such as "= 0.25 XMR", updated as the user
    /// types.</summary>
    [ObservableProperty] private string _sendAmountPreview = string.Empty;
    [ObservableProperty] private bool _sendAmountPreviewIsError;

    /// <summary>Gets what a pasted payment link asked for (its words quoted after where it came from), or why it cannot be
    /// paid.</summary>
    [ObservableProperty] private string _paymentRequestNote = string.Empty;
    [ObservableProperty] private bool _paymentRequestIsProblem;

    /// <summary>Gets the note without the request's own words: only what Xrypt itself says (where the request came from, the
    /// sentence to confirm the address, a wrong network). The form shows it as a notice and the words apart from it.</summary>
    [ObservableProperty] private string _paymentRequestLead = string.Empty;

    /// <summary>Gets the words a request wrote about itself (its name and description), cleaned and without quotation marks;
    /// empty when it wrote none. The form shows them only in a muted quote block that names who says them.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PaymentRequestQuote))]
    [NotifyPropertyChangedFor(nameof(PrimaryAddressMention))]
    [NotifyPropertyChangedFor(nameof(PrimaryAddressWarned))]
    private string _paymentRequestWords = string.Empty;

    /// <summary>Gets who says the words, as the quote block opens: "shop.example says:".</summary>
    [ObservableProperty] private string _paymentRequestSays = string.Empty;

    /// <summary>Gets the words of the request between quotation marks, for the quote block.</summary>
    public string PaymentRequestQuote => PaymentRequestWords.Length > 0 ? "“" + PaymentRequestWords + "”" : string.Empty;

    /// <summary>Sets the note of a request that is shown: what Xrypt says first, the request's own words apart from it, and
    /// the problem a wrong network is, last. The whole note keeps its old shape (the words as a quoted line between), for
    /// whatever reads it as one text.</summary>
    private void SetPaymentRequest(string head, string says, string words, string? wrongNetwork)
    {
        PaymentRequestLead = wrongNetwork is null ? head : head + "\n" + wrongNetwork;
        PaymentRequestSays = says;
        PaymentRequestWords = words;
        PaymentRequestNote = head + (words.Length > 0 ? "\nThe request says: “" + words + "”" : string.Empty)
                                  + (wrongNetwork is null ? string.Empty : "\n" + wrongNetwork);
        PaymentRequestIsProblem = wrongNetwork is not null;
    }

    /// <summary>Takes the note of a request away, with its words and who said them.</summary>
    private void ClearPaymentRequestNote()
    {
        PaymentRequestNote = string.Empty;
        PaymentRequestLead = string.Empty;
        PaymentRequestSays = string.Empty;
        PaymentRequestWords = string.Empty;
        PaymentRequestIsProblem = false;
    }

    /// <summary>Gets who the quote block names as the speaker (the host of the page, "A monero: link"), kept with the
    /// source of the request.</summary>
    private string _paymentRequestSpeaker = string.Empty;

    /// <summary>The address the shown payment request refers to; the note goes when the address
    /// changes.</summary>
    private string _paymentRequestAddress = string.Empty;

    /// <summary>Gets the source of the shown payment request when it was not typed or pasted here
    /// ("your browser (shop.example)", "a monero: link"); empty otherwise.</summary>
    private string _paymentRequestSource = string.Empty;

    /// <summary>Set while <see cref="ApplyPaymentRequest"/> fills the form; a link pasted by hand has
    /// no outside source.</summary>
    private bool _applyingOutsideRequest;

    /// <summary>Repeated on the confirmation, because an unexpected request deserves a second look.</summary>
    [ObservableProperty] private string _confirmRequestSource = string.Empty;

    /// <summary>Gets the paying wallet and account ("From Everyday · Primary account").</summary>
    [ObservableProperty] private string _confirmFromText = string.Empty;

    /// <summary>The amount an outside request filled in; once it changes, the form belongs to the
    /// user.</summary>
    private string _outsideAmountText = string.Empty;

    /// <summary>The amount the last payment link filled in and the address it was for, until the user changes either. The
    /// amount goes with the address, so nobody else is paid what a link asked for.</summary>
    private string _linkAmountText = string.Empty;

    private string _linkAmountAddress = string.Empty;

    /// <summary>Applies a payment request from outside (a monero: link, or the Browser link). It fills an
    /// empty form, or replaces an earlier untouched outside request, opens the Send tab and states the
    /// source. Nothing is sent: the user reviews and confirms as for any payment, and Review waits a moment
    /// so a click meant for something else cannot land on it. It never replaces a payment being confirmed. A
    /// form the user filled, or a payment that may have left and waits to be checked, is replaced only when
    /// <paramref name="userChose"/> is set (the user clicked Open it), and the warning about that payment
    /// stays on screen.</summary>
    internal PaymentOffer ApplyPaymentRequest(OutsidePayment payment, bool userChose = false)
    {
        ArgumentNullException.ThrowIfNull(payment);
        if (ShowSendConfirm || Sending)
        {
            return PaymentOffer.Confirming;
        }

        if (!CanSpend)
        {
            return PaymentOffer.WatchOnly;
        }

        if (!userChose && SendOutcome == SendOutcome.NeedsCheck)
        {
            return PaymentOffer.CheckLastPayment;
        }

        if (!userChose && HasOwnSendInput())
        {
            return PaymentOffer.FormInUse;
        }

        bool replacing = _paymentRequestSource.Length > 0;
        if (SendOutcome != SendOutcome.NeedsCheck)
        {
            SendResult = string.Empty; // a payment that may have left stays visible until the user has checked it
        }

        ClearSendForm();
        _paymentRequestSource = payment.Source;
        _paymentRequestSpeaker = payment.Speaker;
        _applyingOutsideRequest = true;
        try
        {
            SendAddress = payment.Uri; // read like a pasted link: address, amount and note
        }
        finally
        {
            _applyingOutsideRequest = false;
        }

        _outsideAmountText = SendAmountText;
        if (replacing && PaymentRequestNote.Length > 0)
        {
            PaymentRequestNote += " It took the place of an earlier request.";
            PaymentRequestLead += " It took the place of an earlier request.";
        }

        HoldReview();
        SelectedTab = 1;
        return PaymentOffer.Shown;
    }

    /// <summary>Gets whether something in the form came from the user: an address, an amount or extra
    /// recipients that are not an untouched outside request.</summary>
    private bool HasOwnSendInput() =>
        ExtraRecipients.Count > 0 || (ChoosingCoins && _chosenCoins.Count > 0) || (_paymentRequestSource.Length == 0
            ? SendAddress.Trim().Length > 0 || SendAmountText.Trim().Length > 0
            : SendAddress.Trim() != _paymentRequestAddress || SendAmountText != _outsideAmountText);

    /// <summary>How long Review (and Send max) wait after an outside request fills the form.</summary>
    internal static readonly TimeSpan ReviewHoldTime = TimeSpan.FromSeconds(1.5);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanReview))]
    private bool _reviewHeld;

    /// <summary>Gets whether Review and Send max can be pressed: nothing is being prepared, no outside
    /// request has just arrived, and no payment that may have left waits to be checked (a second payment
    /// could pay twice, and starting one would clear the only copy of the first transaction ID).</summary>
    public bool CanReview => !Sending && !ReviewHeld && !SendNeedsCheck;

    private DispatcherTimer? _reviewHold;

    /// <summary>Stops the hold timers of Review and Send now as the wallet closes (on the UI thread, where they
    /// run).</summary>
    private void StopHoldTimers()
    {
        void Stop()
        {
            _reviewHold?.Stop();
            _confirmHold?.Stop();
            _reviewHold = _confirmHold = null;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            Stop();
        }
        else
        {
            Dispatcher.UIThread.Post(Stop);
        }
    }

    /// <summary>Gets whether a hold timer of Review or Send is running (for the checks).</summary>
    internal bool HoldTimerRunning => _reviewHold?.IsEnabled == true || _confirmHold?.IsEnabled == true;

    private void HoldReview()
    {
        ReviewHeld = true;
        _reviewHold?.Stop();
        _reviewHold = new DispatcherTimer { Interval = ReviewHoldTime };
        _reviewHold.Tick += (_, _) =>
        {
            _reviewHold?.Stop();
            ReviewHeld = false;
        };
        _reviewHold.Start();
    }

    /// <summary>Records that the user checked a payment that may have left: its warning goes and outside
    /// requests are accepted again. The vault mark goes first, because a warning dismissed but still marked
    /// there would return after the next lock, while one unmarked but still on screen would not. One press is enough only
    /// when History lists every marked payment as sent, in whichever account, and the screen then says that it does.
    /// Otherwise the first press says that the wallet is still scanning, or that History does not show the payment, and only
    /// a second one, which asks again, records the check (a node that never syncs, or a payment that never left, must not
    /// block sending for good).</summary>
    [RelayCommand]
    private async Task DismissSendResultAsync()
    {
        bool isListed = false;
        if (SendNeedsCheck)
        {
            string said = SendResult;
            bool isSecond = !_secrets.Payments.Values.Any(p => p.NeedsCheck) // nothing to look for
                            || SendResultDetail.EndsWith(NotListedText, StringComparison.Ordinal)
                            || (!IsSynced && SendResultDetail.EndsWith(StillScanningText, StringComparison.Ordinal));
            isListed = (IsSynced || isSecond) && await MarkedAreListedAsync();
            if (_disposed || !SendNeedsCheck || SendResult != said)
            {
                return; // locked, or another warning came, in the meantime
            }

            if (!isListed && !isSecond)
            {
                string again = IsSynced ? NotListedText : StillScanningText;
                string detail = SendResultDetail.EndsWith(StillScanningText, StringComparison.Ordinal)
                    ? SendResultDetail[..^StillScanningText.Length].TrimEnd() : SendResultDetail;
                SendResultDetail = detail.Length > 0 ? detail + " " + again : again;
                return;
            }
        }

        List<SentPayment> marked = _secrets.Payments.Values.Where(p => p.NeedsCheck).ToList();
        foreach (SentPayment p in marked)
        {
            p.NeedsCheck = false;
        }

        if (marked.Count > 0 && await SaveProfileAsync() is { } error)
        {
            foreach (SentPayment p in marked)
            {
                p.NeedsCheck = true;
            }

            Toast(error, ok: false);
            return;
        }

        SendResult = string.Empty;
        ShowUnseenNotice(); // a payment checked and still not listed is one of those now
        if (!isListed)
        {
            Toast("The payment is marked as checked.");
            return;
        }

        string account = marked.Select(p => PayingAccount(p.Account)).Distinct(StringComparer.Ordinal).ToList() is [{ Length: > 0 } one] ? " of " + one : string.Empty;
        string listed = $"History{account} lists {(marked.Count == 1 ? "this payment as sent. Do not send it again." : "these payments as sent. Do not send them again.")}";
        if (IsViewOnly)
        {
            SayOffline(listed); // its warning was in the panel of Offline signing
        }
        else
        {
            SendResult = listed;
            SendOutcome = SendOutcome.Sent;
        }

        RequestRefreshSoon();
        await SoftRefreshAsync(); // so that the History on screen lists it too
    }

    /// <summary>Closes the outcome of a payment that was sent or not sent. A payment that may have left keeps its
    /// warning until <see cref="DismissSendResultAsync"/> records the check.</summary>
    [RelayCommand]
    private void CloseSendResult()
    {
        if (!SendNeedsCheck)
        {
            SendResult = string.Empty;
        }
    }

    /// <summary>Restores, on the first wallet screen after a lock or crash that interrupted a broadcast, the
    /// warning the lock removed, for every payment the vault still marks as needing a check.</summary>
    private void ShowPaymentsToCheck()
    {
        List<string> marked = _secrets.Payments.Where(p => p.Value.NeedsCheck).Select(p => p.Key).ToList();
        if (marked.Count == 0)
        {
            return;
        }

        SendResult = (marked.Count == 1
            ? "The send was cut off, and the transaction might still have been broadcast. "
            : "The send was cut off, and these transactions might still have been broadcast. ") + LookFor(marked) + " before you send again.";
        SendOutcome = SendOutcome.NeedsCheck; // after the text, because a new message on its own reads as not sent

        // What the vault recorded, so the payment can be compared with the payee or found by its txid elsewhere.
        var paid = marked.SelectMany(id => _secrets.Payments[id].Destinations)
            .Select(d => $"{(d.Address.Length > 16 ? d.Address[..6] + "…" + d.Address[^6..] : d.Address)} {XmrAmount.Format(d.Amount)} XMR")
            .ToList();
        if (paid.Count > 0)
        {
            SendResultDetail = (marked.Count == 1 ? "It paid " : "They paid ") + string.Join(", ", paid) + ".";
        }
    }

    /// <summary>Returns "Look for txid ... in History", with the account whose History lists it when that is not plain:
    /// a wallet opens on its first account, and History shows one account at a time.</summary>
    private string LookFor(IReadOnlyList<string> txIds)
    {
        List<string> accounts = txIds.Select(id => PayingAccount(_secrets.Payments.GetValueOrDefault(id.ToLowerInvariant())?.Account)).ToList();
        bool one = accounts.Distinct(StringComparer.Ordinal).Count() == 1;
        string ids = string.Join(", ", txIds.Select((id, i) => one || accounts[i].Length == 0 ? id : $"{id} ({accounts[i]})"));
        return $"Look for {(txIds.Count == 1 ? "txid" : "txids")} {ids} in History" + (one && accounts[0].Length > 0 ? " of " + accounts[0] : string.Empty);
    }

    private string PayingAccount(uint? account) => account is not { } a || (a == 0 && !HasSeveralAccounts) ? string.Empty
        : AccountLabel(a) is { Length: > 0 } label ? $"account “{label}”"
        : a == 0 ? "the primary account" : $"account #{a}";

    /// <summary>Gets whether a row says that this wallet sent the transaction and it did not fail.</summary>
    private static bool IsSentRow(TransferEntry e) => e.Type is "out" or "pending";

    /// <summary>Gets or sets what lists the history of every account instead of the backend (for the checks).</summary>
    internal Func<CancellationToken, Task<IReadOnlyList<TransferEntry>>>? WholeHistoryForCheck { get; set; }

    /// <summary>Returns whether History lists every payment marked as needing a check as sent. When that cannot be read, it
    /// does not. It is asked twice when the first answer lacks one: wallet-rpc collects the sent payments before it looks at
    /// what waits in the node, so the call that finds a payment there does not list it yet.</summary>
    private async Task<bool> MarkedAreListedAsync()
    {
        List<string> marked = _secrets.Payments.Where(p => p.Value.NeedsCheck).Select(p => p.Key).ToList();
        if (marked.Count == 0)
        {
            return false;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            for (int asked = 0; asked < 2; asked++)
            {
                IReadOnlyList<TransferEntry> all = await (WholeHistoryForCheck?.Invoke(timeout.Token) ?? _wallet.GetWholeHistoryAsync(timeout.Token));
                HashSet<string> sent = WithOwnPayments(all).Where(IsSentRow).Select(e => e.TxId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (marked.All(sent.Contains))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Said at the first press of I checked it when History does not list the payment as sent.</summary>
    internal const string NotListedText =
        "History does not show this payment as sent. It may still have left, and then a second payment pays twice. Ask the recipient, or look up the txid in a block explorer, then press I checked it again.";

    /// <summary>Said at the first press of I checked it while the wallet is not synced.</summary>
    internal const string StillScanningText =
        "The wallet is still scanning, so History may not show the payment yet. Wait for Synced, or press I checked it again.";

    /// <summary>Gets or sets the contact picked from the address book, which fills the
    /// address.</summary>
    [ObservableProperty] private ContactRow? _selectedSendContact;

    /// <summary>Gets the contact the form pays: picked, with the address unchanged since. It is kept
    /// separately from the picker selection, which a picker drops when the contact list moves the
    /// item.</summary>
    private ContactRow? _payee;

    /// <summary>Contact addresses replaced since the payment being built was captured; a payment to
    /// one of them is set aside when it is ready, as happens once the confirmation shows.</summary>
    private readonly HashSet<string> _replacedAddresses = new(StringComparer.Ordinal);

    private const string ReplacedWhileBuilding =
        "The address of a contact changed while this payment was being built, so nothing left. Review it again.";

    /// <summary>Gets a warning when an address in the form starts and ends like a known one (a contact, an
    /// address of this wallet, one paid before) without being it, which points to address poisoning or
    /// malware that replaced a copied address with a lookalike. Every recipient is checked, each named by
    /// position when there are several.</summary>
    public string SendAddressLookalike =>
        LookalikeWarningFor(new[] { SendAddress }.Concat(ExtraRecipients.Select(r => r.Address)).ToList());

    /// <summary>Gets the warning for the first recipient alone, shown below its address; the other recipients show
    /// theirs on their own rows (the combined warning above serves the checks and the confirmation snapshot).</summary>
    public string PrimaryAddressLookalike => LookalikeWarning(SendAddress);

    /// <summary>Gets the sentence added to that warning when the words of the request in the form name a saved contact whose
    /// address the request does not pay: "This request mentions Alice, but the address is not the one saved for Alice." Empty
    /// when the form holds no request, or the words name nobody saved, or only the contact the address belongs to.</summary>
    public string PrimaryAddressMention => RequestMention(PaymentRequestWords, SendAddress);

    /// <summary>Gets whether the warning below the first recipient shows: a lookalike, or a request naming a contact it does
    /// not pay.</summary>
    public bool PrimaryAddressWarned => PrimaryAddressLookalike.Length > 0 || PrimaryAddressMention.Length > 0;

    /// <summary>Returns the mention warning for words and the address they ask to pay (see <see cref="PrimaryAddressMention"/>).</summary>
    private string RequestMention(string words, string? address)
    {
        if (words.Length == 0 || MoneroAddress.AddressIn(address) is not { } paid)
        {
            return string.Empty;
        }

        string? own = _profile.ContactNameFor(paid);
        IEnumerable<string> others = _profile.Contacts.Select(c => c.Name)
            .Where(n => !string.Equals(n, own, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase);
        return ReviewText.MentionWarning(ReviewText.NamesMentioned(words, others));
    }

    /// <summary>Follows a recipient that was added or removed: the warning follows its address and stops following a
    /// removed row.</summary>
    private void OnExtraRecipientsChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e)
    {
        foreach (RecipientRow row in e.OldItems?.OfType<RecipientRow>() ?? [])
        {
            row.PropertyChanged -= OnRecipientChanged;
        }

        foreach (RecipientRow row in e.NewItems?.OfType<RecipientRow>() ?? [])
        {
            row.PropertyChanged += OnRecipientChanged;
            row.LookalikeOf = address => LookalikeComparisonOf(address);
            row.RefreshWarnings();
        }

        OnPropertyChanged(nameof(SendAddressLookalike));
    }

    private void OnRecipientChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(RecipientRow.Address))
        {
            OnPropertyChanged(nameof(SendAddressLookalike));
        }
    }

    /// <summary>Gets the same warning for the payment being confirmed, captured with it.</summary>
    [ObservableProperty] private string _confirmLookalike = string.Empty;

    /// <summary>Returns what to say about <paramref name="address"/> when it resembles a known address without
    /// being one; empty otherwise. A contact or an address of this wallet counts as known as it is, while an
    /// address paid before only reveals what a lookalike would copy (paying a lookalike once does not make it
    /// trusted).</summary>
    internal string LookalikeWarning(string? address) =>
        FindLookalike(address) is { } found
            ? $"This address starts and ends like {found.Whose}, but it is another address. Scammers and " +
              "malware that swaps addresses create addresses like this. Compare each character before paying."
            : string.Empty;

    /// <summary>Returns the known address that <paramref name="address"/> starts and ends like without being it, and
    /// its owner; null when it is no lookalike or is itself known.</summary>
    private (string Known, string Whose)? FindLookalike(string? address)
    {
        string a = MoneroAddress.AddressIn(address) ?? string.Empty;
        // The other wallets of this vault under this password (the decoy knows only its own), by main address.
        var otherWallets = _profile.Profile.Wallets.Where(w => w.Id != WalletId && w.Address.Length > 0)
            .Select(w => (w.Address, "the address of your wallet " + w.Name)).ToList();
        if (a.Length == 0 || _profile.Contacts.Any(c => c.Address == a) || a == PrimaryAddress || Addresses.Any(r => r.Address == a)
            || otherWallets.Any(w => w.Address == a)
            || _knownByAccount.Values.Any(list => list.Any(k => k.Address == a && k.Whose != PaidBefore)))
        {
            return null;
        }

        IEnumerable<(string Address, string Whose)> known = _profile.Contacts.Select(c => (c.Address, c.Name + "'s address"))
            .Append((PrimaryAddress, "the address of this wallet"))
            .Concat(otherWallets)
            .Concat(Addresses.Select(r => (r.Address, OwnAddress)))
            .Concat(_entries.SelectMany(e => e.Destinations ?? []).Select(d => (d.Address, PaidBefore)))
            .Concat(KeptRecipients())
            .Concat(_knownByAccount.Values.SelectMany(list => list)); // every account, not only the one on screen
        foreach ((string knownAddress, string whose) in known)
        {
            if (MoneroAddress.IsLookalike(a, knownAddress))
            {
                return (knownAddress.Trim(), whose);
            }
        }

        return null;
    }

    /// <summary>Returns the lookalike of one address next to the known address it resembles, or null when there is
    /// none.</summary>
    private LookalikeComparison? LookalikeComparisonOf(string? address, string heading = "") =>
        FindLookalike(address) is { } found && MoneroAddress.AddressIn(address) is { } candidate
            ? new LookalikeComparison(heading, char.ToUpperInvariant(found.Whose[0]) + found.Whose[1..], found.Known, candidate)
            : null;

    /// <summary>Gets the address of the first recipient next to the known one it resembles, shown below the warning on
    /// the form (the other recipients show theirs on their own rows).</summary>
    public IReadOnlyList<LookalikeComparison> SendLookalikeComparisons =>
        LookalikeComparisonOf(SendAddress, ExtraRecipients.Count > 0 ? "Recipient 1" : string.Empty) is { } found ? [found] : [];

    /// <summary>Gets each recipient of the payment being confirmed that resembles a known address, next to that
    /// address.</summary>
    public IReadOnlyList<LookalikeComparison> ConfirmLookalikeComparisons
    {
        get
        {
            var lines = ConfirmLines.Select(l => l.Address).ToList();
            return lines.Select((a, i) => LookalikeComparisonOf(a, lines.Count > 1 ? $"Recipient {i + 1}" : string.Empty))
                .OfType<LookalikeComparison>().ToList();
        }
    }

    /// <summary>Updates what depends on the warning: the comparisons and the name and warning of every extra recipient
    /// (each follows the contacts and the known addresses, as the warning of the form does).</summary>
    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName == nameof(SendAddressLookalike))
        {
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(PrimaryAddressLookalike)));
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(PrimaryAddressMention)));
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(PrimaryAddressWarned)));
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(SendLookalikeComparisons)));
            foreach (RecipientRow row in ExtraRecipients)
            {
                row.RefreshWarnings();
            }
        }
        else if (e.PropertyName == nameof(ConfirmLookalike))
        {
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(ConfirmLookalikeComparisons)));
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(ConfirmHasWarning)));
        }
    }

    /// <summary>The accounts whose addresses have been read at least once, and whether a payment must wait for that
    /// (not on a screen without a backend). The lookalike warning knows the subaddresses of an account only after
    /// that, so a payment is reviewed only once it does.</summary>
    private readonly HashSet<uint> _addressesLoaded = new();
    private bool _waitsForAddresses;

    private bool WaitingForAddresses => _waitsForAddresses && !_addressesLoaded.Contains(AccountIndex);

    /// <summary>Makes a screen without a backend wait for its addresses as a real one does, until <see
    /// cref="MarkAddressesLoadedForCheck"/> (for the checks).</summary>
    internal void WaitForAddressesForCheck() => _waitsForAddresses = true;

    internal void MarkAddressesLoadedForCheck() => _addressesLoaded.Add(AccountIndex);

    internal const string WaitForAddressesText = "The wallet is still loading the addresses of this account. Try again shortly.";

    /// <summary>Said, with how far the scan is, when a payment is asked for before it has ended (see <see
    /// cref="HoldsForScan"/>).</summary>
    internal const string WaitForScanText =
        "The wallet has not finished its scan, so its balance can still count coins that are already spent. Review the payment once the scan is done.";

    private string WaitForScanMessage => WaitForScanText + " " + SyncText;

    /// <summary>Shown when Review or Send max is pressed while the wallet restarts.</summary>
    internal const string RestartingText = "The wallet is still starting. Try again after it has started.";

    /// <summary>Said when the backend that built the payment under review is gone. The payment names its coins by their place in
    /// that backend's scan, and another one can have them in another order.</summary>
    internal const string BuiltByOldBackendText =
        "Nothing was sent, because the wallet backend that built this payment has stopped. Review the payment again.";

    private const string OwnAddress = "one of the addresses of this wallet";
    private const string PaidBefore = "an address you have paid before";

    /// <summary>Returns the warnings for every recipient of a payment: a single warning when one recipient
    /// resembles a known address, and each one named by position when several do.</summary>
    internal string LookalikeWarningFor(IReadOnlyList<string> addresses)
    {
        var found = addresses.Select((a, i) => (Number: i + 1, Warning: LookalikeWarning(a))).Where(x => x.Warning.Length > 0).ToList();
        return found.Count switch
        {
            0 => string.Empty,
            1 when addresses.Count == 1 => found[0].Warning,
            _ => string.Join("\n", found.Select(x => $"Recipient {x.Number}: {x.Warning}")),
        };
    }

    /// <summary>What the wallet knows about the addresses of each account and whom that account paid, kept
    /// across account switches, because the warning above must know a subaddress of another account, or a
    /// payee paid from it, as well as those on screen.</summary>
    private readonly Dictionary<uint, List<(string Address, string Whose)>> _knownByAccount = new();

    /// <summary>When the other accounts were last read (<see cref="Clock"/>), or null when not
    /// yet.</summary>
    private long? _knownElsewhere;

    private static readonly TimeSpan KnownElsewhereEvery = TimeSpan.FromMinutes(2);

    /// <summary>Stores what is known about <paramref name="account"/> (merged with earlier knowledge, so a
    /// briefly failing refresh forgets nothing) and signals that the form warning may have changed.</summary>
    internal void NoteKnown(uint account, IEnumerable<(string Address, string Whose)> known)
    {
        List<(string Address, string Whose)> merged = (_knownByAccount.TryGetValue(account, out var before) ? before.Concat(known) : known)
            .Where(k => k.Address.Length > 0).DistinctBy(k => k.Address).ToList();
        _knownByAccount[account] = merged;

        // Only when something new was learned, because every refresh records the same addresses again, and a
        // warning raised again with the same text would bring back a callout the user closed (and move the form
        // under the pointer).
        if (before is null || !merged.SequenceEqual(before))
        {
            OnPropertyChanged(nameof(SendAddressLookalike));
        }
    }

    /// <summary>Records the account on screen: its addresses and the people it paid.</summary>
    private void NoteKnownOnScreen() =>
        NoteKnown(AccountIndex, Addresses.Select(r => (r.Address, OwnAddress))
            .Concat(_entries.SelectMany(e => e.Destinations ?? []).Select(d => (d.Address, PaidBefore)))
            .Concat(KeptRecipients()));

    /// <summary>Returns the recipients of the payments recorded in the vault, of every account. They are known from the
    /// unlock on, while wallet-rpc lists a payment only once its scan has reached the payment's block.</summary>
    private IEnumerable<(string Address, string Whose)> KeptRecipients() =>
        _secrets.Payments.Values.SelectMany(p => p.Destinations).Select(d => (d.Address, PaidBefore));

    private bool _readingElsewhere;

    /// <summary>Reads the addresses and payees of the other accounts at most every couple of minutes, one pass at
    /// a time and outside the refresh gate. Never throws.</summary>
    private async Task ReadKnownElsewhereAsync()
    {
        if (_readingElsewhere || _disposed || (_knownElsewhere is { } read && SteadyClock.Elapsed(read, Clock()) < KnownElsewhereEvery))
        {
            return;
        }

        _readingElsewhere = true;
        try
        {
            await RefreshKnownElsewhereAsync(_cts.Token);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex)
        {
            Xrypt.Engine.Logging.Log.InfoOnce("known-elsewhere", "Addresses of other accounts not loaded: " + ex.GetType().Name);
        }
        finally
        {
            _readingElsewhere = false;
        }
    }

    private async Task RefreshKnownElsewhereAsync(CancellationToken ct)
    {
        _knownElsewhere = Clock();
        uint onScreen = AccountIndex;
        foreach (AccountChoice account in Accounts.ToArray())
        {
            if (account.Index == onScreen)
            {
                continue;
            }

            var found = new List<(string Address, string Whose)>();
            try
            {
                found.AddRange((await _wallet.GetAddressesAsync(account.Index, ct)).Select(a => (a.Address, OwnAddress)));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // not now; the next pass asks again
            }

            try
            {
                found.AddRange(WithKeptDestinations(await _wallet.GetHistoryAsync(account.Index, ct)).SelectMany(e => e.Destinations ?? []).Select(d => (d.Address, PaidBefore)));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // the history is unavailable until the wallet has scanned
            }

            NoteKnown(account.Index, found);
        }
    }

    /// <summary>Gets the name of the saved contact whose address the form holds, exactly; empty when it is nobody's. The
    /// form shows it only as the "Saved contact" badge, which nothing a request says can reach.</summary>
    public string SendContactName => _profile.ContactNameFor(SendAddress) ?? string.Empty;

    partial void OnSelectedSendContactChanged(ContactRow? value)
    {
        if (value is not null)
        {
            _payee = value;
            SendAddress = value.Address;
        }
    }

    /// <summary>Follows a contact edited or deleted from the Contacts tab of any wallet. A form
    /// paying it moves to the new address, or, after a deletion, keeps the address and drops the
    /// name. A payment already built for the old address is set aside for another review.</summary>
    internal void OnContactChanged(ContactRow row, string oldAddress, bool removed)
    {
        if (removed && ReferenceEquals(_editingContact, row))
        {
            CancelContact(); // deleted from the Contacts tab of another wallet while being edited here
        }

        if (ReferenceEquals(_payee, row))
        {
            if (removed)
            {
                _payee = null;
                SelectedSendContact = null;
            }
            else
            {
                SendAddress = row.Address;
                SelectedSendContact = row; // back in the picker if the list move dropped it
            }
        }

        foreach (RecipientRow r in ExtraRecipients)
        {
            r.OnContactChanged(row, removed);
        }

        if (!removed && oldAddress != row.Address)
        {
            _replacedAddresses.Add(oldAddress); // a payment still being built to it is set aside when ready
            if (ShowSendConfirm && ConfirmLines.Any(l => l.Address == oldAddress))
            {
                CancelSend();
                SendResult = $"The address of {row.Name} changed, so nothing left. Review the payment again.";
            }
        }

        OnContactNamesChanged();
    }

    /// <summary>Redraws the names shown for addresses after the address book changed.</summary>
    internal void OnContactNamesChanged()
    {
        OnPropertyChanged(nameof(SendContactName));
        OnPropertyChanged(nameof(SendAddressLookalike));
        RebuildHistoryRows(); // destinations show contact names
    }

    /// <summary>Returns the text of a request as placed between the quotation marks of the app, without quotation
    /// marks of its own (one could close the app quotation and make what follows read as the app
    /// speaking).</summary>
    internal static string InsideQuotes(string words)
    {
        var sb = new System.Text.StringBuilder(words.Length);
        foreach (System.Text.Rune r in words.EnumerateRunes())
        {
            // Every opening and closing quotation mark, and the other marks that can pass for one.
            bool quote = r.Value is '"' or 0x201C or 0x201D or 0x201E or 0x201F or 0x00AB or 0x00BB or 0x2033 or 0x2036 or 0xFF02
                             or 0x275D or 0x275E or 0x301D or 0x301E or 0x301F
                             or 0x2E42 or 0x02DD or 0x02BA or 0x3003 or (>= 0x1F676 and <= 0x1F678)
                         || System.Text.Rune.GetUnicodeCategory(r) is UnicodeCategory.InitialQuotePunctuation or UnicodeCategory.FinalQuotePunctuation;
            if (quote)
            {
                sb.Append('\'');
            }
            else
            {
                sb.Append(r.ToString());
            }
        }

        return sb.ToString();
    }

    partial void OnSendAddressChanged(string value)
    {
        // A pasted monero: link fills the form, amount included, instead of being sent as an address.
        if (MoneroUri.IsUri(value))
        {
            if (!_applyingOutsideRequest)
            {
                _paymentRequestSource = string.Empty; // typed or pasted here
                _paymentRequestSpeaker = string.Empty;
            }

            MoneroPaymentRequest? request = MoneroUri.TryParse(value, out string? problem);
            if (request is null)
            {
                SetPaymentRequest(problem ?? "That payment link is not usable.", string.Empty, string.Empty, null);
                PaymentRequestIsProblem = true;
                _paymentRequestAddress = string.Empty; // no address yet, so whatever is typed next removes the note
                return;
            }

            _paymentRequestAddress = request.Address;
            SendAddress = request.Address; // enters this handler again with a plain address
            ForgetLinkAmount(); // a link before this one asked for it
            if (request.Amount is { } amount)
            {
                (_linkAmountText, _linkAmountAddress) = (XmrAmount.Format(amount), request.Address);
                SendAmountText = _linkAmountText;
            }

            // A request shows where it came from (outside, or a link pasted here) first. Its own words never read as the
            // app speaking: they are kept apart, quoted, under the name of who says them.
            string words = InsideQuotes(string.Join(": ", new[] { request.RecipientName, request.Description }.Where(w => w.Length > 0)));
            string head = (_paymentRequestSource.Length > 0 ? $"Opened from {_paymentRequestSource}." : "A pasted payment link.")
                          + " Confirm the address with the page or person asking before you pay.";
            string says = (_paymentRequestSpeaker.Length > 0 ? _paymentRequestSpeaker : "A pasted link") + " says:";

            // A link for another network cannot be paid from this wallet, so say so now rather than
            // at Review.
            string? wrongNetwork = MoneroAddress.Problem(request.Address, _secrets.Network);
            SetPaymentRequest(head, says, words, wrongNetwork); // the problem is its own line, after the words of the request
            return;
        }

        if (_payee is { } payee && payee.Address != value.Trim())
        {
            _payee = null; // edited away from the picked contact
            SelectedSendContact = null;
        }

        string typed = value.Trim();
        if (PaymentRequestNote.Length > 0 && (typed.Length == 0 || typed != _paymentRequestAddress))
        {
            ClearPaymentRequestNote(); // the request was for another address
            _paymentRequestAddress = string.Empty;
            _paymentRequestSource = string.Empty;
            _paymentRequestSpeaker = string.Empty;
        }

        if (typed != _linkAmountAddress)
        {
            ForgetLinkAmount(); // it was asked for by whoever the link paid, not by this payee
        }
    }

    /// <summary>Empties the amount a payment link filled in. An amount the user typed stays.</summary>
    private void ForgetLinkAmount()
    {
        bool isShown = _linkAmountText.Length > 0 && SendAmountText == _linkAmountText;
        _linkAmountText = _linkAmountAddress = string.Empty;
        if (isShown)
        {
            SendAmountText = string.Empty;
        }
    }

    partial void OnSendAmountTextChanged(string value)
    {
        (SendAmountPreview, SendAmountPreviewIsError) = PreviewAmount(value);
        if (value != _linkAmountText)
        {
            _linkAmountText = _linkAmountAddress = string.Empty; // the user's own now, also when it is typed back
        }
    }

    /// <summary>Returns "= 0.25 XMR", or why the text is not an amount.</summary>
    internal static (string preview, bool isError) PreviewAmount(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return (string.Empty, false);
        }

        if (XmrAmount.TryParse(value, out decimal xmr, out string? error))
        {
            return (XmrAmount.LooksThousandsGrouped(value)
                ? $"= {XmrAmount.Format(xmr)} XMR (the separator counts as a decimal point)"
                : $"= {XmrAmount.Format(xmr)} XMR", false);
        }

        return (error ?? "That amount is not valid.", true);
    }

    [ObservableProperty] private int _sendPriority = 0; // Default (index 0 in SendTab.axaml) lets the wallet pick the fee tier

    /// <summary>Gets the extra recipients of the same transaction, which share one fee.</summary>
    public ObservableCollection<RecipientRow> ExtraRecipients { get; } = new();

    public bool HasExtraRecipients => ExtraRecipients.Count > 0;

    [RelayCommand]
    private void AddRecipient()
    {
        if (ExtraRecipients.Count + 1 >= MoneroWalletService.MaxDestinations)
        {
            if (!SendNeedsCheck) // never over the warning about a payment that may have left
            {
                SendResult = $"A single transaction pays {MoneroWalletService.MaxDestinations} recipients at most.";
            }

            return;
        }

        ExtraRecipients.Add(new RecipientRow(ExtraRecipients.Count + 2, _profile));
        OnPropertyChanged(nameof(HasExtraRecipients));
    }

    [RelayCommand]
    private void RemoveRecipient(RecipientRow? row)
    {
        if (row is null || !ExtraRecipients.Remove(row))
        {
            return;
        }

        for (int i = 0; i < ExtraRecipients.Count; i++)
        {
            ExtraRecipients[i].Renumber(i + 2);
        }

        OnPropertyChanged(nameof(HasExtraRecipients));
    }

    // ------------------------------------------------------------------ outcome

    /// <summary>Gets one line about the outcome of the last send attempt ("12.5 XMR sent", or why
    /// not).</summary>
    [ObservableProperty] private string _sendResult = string.Empty;

    /// <summary>Gets the second line of a completed send: the fee and when the funds
    /// move.</summary>
    [ObservableProperty] private string _sendResultDetail = string.Empty;

    /// <summary>Gets how <see cref="SendResult"/> is presented: success, check before retrying, or not
    /// sent.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SendSucceeded))]
    [NotifyPropertyChangedFor(nameof(SendNeedsCheck))]
    [NotifyPropertyChangedFor(nameof(SendFailed))]
    [NotifyPropertyChangedFor(nameof(CanReview))]
    [NotifyPropertyChangedFor(nameof(OfflineShowsCheck))]
    private SendOutcome _sendOutcome;

    public bool SendSucceeded => SendOutcome == SendOutcome.Sent;

    public bool SendNeedsCheck => SendOutcome == SendOutcome.NeedsCheck;

    public bool SendFailed => SendOutcome == SendOutcome.Failed;

    // Any message counts as not sent until a send path states otherwise; clearing it clears the
    // outcome.
    partial void OnSendResultChanged(string value)
    {
        if (value.Length == 0)
        {
            SendOutcome = SendOutcome.None;
            SendResultDetail = string.Empty;
            OfferSaveRecipient = false;
        }
        else if (SendOutcome == SendOutcome.None)
        {
            SendOutcome = SendOutcome.Failed;
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanReview))]
    [NotifyPropertyChangedFor(nameof(CoinChoicesEditable))]
    [NotifyPropertyChangedFor(nameof(SendAnnouncement))]
    private bool _sending;

    /// <summary>Gets whether a confirmed payment is being sealed and broadcast. A lock waits for it (see
    /// ProfileViewModel), so its outcome is known and written to the vault before the session closes. It is not set
    /// while a payment is being prepared.</summary>
    internal bool Relaying
    {
        get => _relaying;
        private set
        {
            if (_relaying != value)
            {
                _relaying = value;
                OnPropertyChanged(nameof(SendAnnouncement));
            }
        }
    }

    private bool _relaying;

    /// <summary>Gets what a screen reader is told, politely, while a payment is being prepared or broadcast; empty
    /// otherwise. How it ended (sent, not sent, may have left) is told by the outcome on the Send tab, which is a live
    /// region of its own.</summary>
    public string SendAnnouncement => Relaying ? "Sending the payment." : Sending ? "Preparing the payment for review." : string.Empty;

    /// <summary>Simulates a broadcast in progress without a backend (for the checks).</summary>
    internal void RelayingForCheck(bool value) => Relaying = value;

    /// <summary>Gets whether to offer saving the address after paying one that is not in the
    /// address book.</summary>
    [ObservableProperty] private bool _offerSaveRecipient;
    private string _lastRecipientAddress = string.Empty;

    [RelayCommand]
    private void SaveRecipientAsContact()
    {
        OfferSaveRecipient = false;
        StartNewContact(_lastRecipientAddress);
        SelectedTab = 3;
    }

    // ------------------------------------------------------------------ confirmation

    // Send confirmation overlay (an irreversible action, so it is always confirmed)
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CoinChoicesEditable))]
    private bool _showSendConfirm;
    [ObservableProperty] private string _sendSummary = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAmountPad))]
    [NotifyPropertyChangedFor(nameof(ConfirmFeePad))]
    [NotifyPropertyChangedFor(nameof(ConfirmTotalPad))]
    [NotifyPropertyChangedFor(nameof(ConfirmSendName))]
    private string _confirmAmountText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAmountPad))]
    [NotifyPropertyChangedFor(nameof(ConfirmFeePad))]
    [NotifyPropertyChangedFor(nameof(ConfirmTotalPad))]
    private string _sendFeeText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmAmountPad))]
    [NotifyPropertyChangedFor(nameof(ConfirmFeePad))]
    [NotifyPropertyChangedFor(nameof(ConfirmTotalPad))]
    private string _sendTotalText = string.Empty;

    /// <summary>Returns what follows the whole part of an amount ("0.25 XMR" becomes ".25 XMR"): the characters from
    /// the position of its decimal point, present or implied, to the end.</summary>
    internal static int AfterWholePart(string amount)
    {
        int end = amount.IndexOf('.');
        if (end < 0)
        {
            end = amount.IndexOf(' ');
        }

        return end < 0 ? 0 : amount.Length - end;
    }

    private int LongestAfterWholePart => Math.Max(AfterWholePart(ConfirmAmountText), Math.Max(AfterWholePart(SendFeeText), AfterWholePart(SendTotalText)));

    /// <summary>Returns how many characters an amount gives up at its right end on the confirmation so the decimal
    /// points of the amount, the fee and the total line up (they use a monospaced font).</summary>
    public int ConfirmAmountPad => LongestAfterWholePart - AfterWholePart(ConfirmAmountText);

    public int ConfirmFeePad => LongestAfterWholePart - AfterWholePart(SendFeeText);

    public int ConfirmTotalPad => LongestAfterWholePart - AfterWholePart(SendTotalText);

    /// <summary>Gets the captured destination the prepared transaction actually pays (single
    /// recipient). The overlay binds to this value, not to the live SendAddress field, so nothing
    /// typed under the overlay can make the display differ from what Confirm broadcasts.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmSendName))]
    [NotifyPropertyChangedFor(nameof(ConfirmRecipientSpoken))]
    private string _confirmSendAddress = string.Empty;

    /// <summary>Gets what a screen reader says for the recipient address of a payment to one: in full, in groups of four.</summary>
    public string ConfirmRecipientSpoken => "Recipient address: " + ReviewText.InGroupsOfFour(ConfirmSendAddress);

    /// <summary>Gets the accessible name of Send now: the amount and the first and last six characters of the address.</summary>
    public string ConfirmSendName => ReviewText.SendNowName(ConfirmAmountText, ConfirmSendAddress, ConfirmHasSeveral ? ConfirmLines.Count : 1);

    /// <summary>Gets the name of the saved contact the single recipient is, exactly; empty when it is nobody saved.</summary>
    [ObservableProperty] private string _confirmRecipientName = string.Empty;

    /// <summary>Gets where the request this payment answers says it came from ("your browser (shop.example)"); empty when
    /// the payment does not answer one that came from outside.</summary>
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ConfirmRequestFromName))] private string _confirmRequestFrom = string.Empty;

    /// <summary>Gets the words that request wrote about itself, as they were when the payment was prepared.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConfirmRequestQuote))]
    [NotifyPropertyChangedFor(nameof(ConfirmRequestQuoteName))]
    private string _confirmRequestWords = string.Empty;

    /// <summary>Gets who says them ("shop.example says:").</summary>
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ConfirmRequestQuoteName))] private string _confirmRequestSays = string.Empty;

    /// <summary>Gets the sentence naming a saved contact the request mentions but does not pay; empty when there is none.</summary>
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ConfirmHasWarning))] private string _confirmRequestMention = string.Empty;

    /// <summary>Gets whether the red notice about the address shows: a lookalike, or a request naming a contact it does not pay.</summary>
    public bool ConfirmHasWarning => ConfirmLookalike.Length > 0 || ConfirmRequestMention.Length > 0;

    public string ConfirmRequestQuote => ConfirmRequestWords.Length > 0 ? "\u201C" + ConfirmRequestWords + "\u201D" : string.Empty;

    public string ConfirmRequestFromName => $"Request from {ConfirmRequestFrom}. Xrypt cannot confirm the sender, so check the address.";

    public string ConfirmRequestQuoteName => $"{ConfirmRequestSays} {ConfirmRequestQuote}. Not checked by Xrypt.";

    /// <summary>Captures, as the payment is prepared, what the request this payment answers said: where it came from, its own
    /// words and the contacts it names without paying them. Nothing is captured for a payment to any other address.</summary>
    internal (string From, string Says, string Words, string Mention) CaptureRequest(IEnumerable<string> addresses)
    {
        if (_paymentRequestAddress.Length == 0 || !addresses.Contains(_paymentRequestAddress, StringComparer.Ordinal))
        {
            return (string.Empty, string.Empty, string.Empty, string.Empty);
        }

        return (_paymentRequestSource, PaymentRequestSays, PaymentRequestWords, RequestMention(PaymentRequestWords, _paymentRequestAddress));
    }

    internal void ApplyCapturedRequest((string From, string Says, string Words, string Mention) request)
    {
        ConfirmRequestFrom = request.From;
        ConfirmRequestSays = request.Says;
        ConfirmRequestWords = request.Words;
        ConfirmRequestMention = request.Mention;
    }

    private void ClearConfirmRequest() => ApplyCapturedRequest((string.Empty, string.Empty, string.Empty, string.Empty));

    /// <summary>Gets the captured recipients of a transaction that pays several.</summary>
    public ObservableCollection<ConfirmLine> ConfirmLines { get; } = new();

    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ConfirmSendName))] private bool _confirmHasSeveral;

    /// <summary>Gets a warning set when the prepared fee is unusually high relative to the amount,
    /// so a habituated user cannot click through a fee spike without notice.</summary>
    [ObservableProperty] private string _sendFeeWarning = string.Empty;

    // Transaction built by ReviewSend (do_not_relay) and broadcast only on explicit confirmation.
    // It holds the exact fee; discarding it (Cancel) means nothing ever reaches the network.
    private TransferResult? _preparedTx;
    private decimal _preparedAmount;

    // Prepared send-all (Send max): the same do_not_relay contract, but it may span several
    // transactions. Mutually exclusive with _preparedTx; exactly one is non-null while the
    // confirmation overlay is up.
    private SweepAllResult? _preparedSweep;

    // Whom the prepared payment pays (trimmed address, atomic amount), for the vault record. Set and
    // cleared together with _preparedTx and _preparedSweep; a send-all keeps its single address here.
    private List<SentDestination>? _preparedDestinations;

    // The account the prepared payment is paid from; the picker can move on before it is confirmed.
    private uint _preparedAccount;

    // The backend that built the prepared payment, the only one that may send it.
    private MoneroWalletService? _preparedBy;

    /// <summary>Takes a payment under review away as the wallet starts another backend (Retry after the old one
    /// stopped).</summary>
    private void DropReviewOfOldBackend()
    {
        if (ShowSendConfirm)
        {
            CancelSend();
            SendResult = BuiltByOldBackendText;
        }
    }

    // The payment proof is the transaction key of the most recent send, which is safe to share for verification
    // on an explorer.
    [ObservableProperty] private bool _hasLastTx;
    [ObservableProperty] private string _lastTxId = string.Empty;
    [ObservableProperty] private string _lastTxKey = string.Empty;

    [RelayCommand]
    private void CopyLastTxId() => Copy(LastTxId, "Transaction ID");

    [RelayCommand]
    private void CopyLastTxKey() => Copy(LastTxKey, "Transaction key");

    /// <summary>Returns how a recipient is shown: a contact name, one of your own wallets, or a short
    /// address.</summary>
    private string Who(string address) =>
        _profile.ContactNameFor(address)
        ?? (address == PrimaryAddress ? "This wallet" : null)
        ?? (_profile.NameOfWalletWithAddress(address) is { } own ? own + " (your wallet)" : null)
        ?? (address.Length > 20 ? address[..8] + "…" + address[^8..] : address);

    /// <summary>The first step of sending: validates the form, builds the transaction without
    /// broadcasting it (do_not_relay) and shows the exact fee in the confirmation overlay. Monero
    /// transactions cannot be reversed, so the user confirms with the real cost in view, and
    /// problems such as insufficient funds for amount and fee appear here, before anything is
    /// committed.</summary>
    [RelayCommand]
    private async Task ReviewSendAsync()
    {
        // Reentrancy guard. The form stays reachable by keyboard under the overlay, and a second prepare
        // racing a pending confirmation could make the display differ from the broadcast, so one prepared
        // transaction exists at a time, driven only by the overlay buttons. It also holds briefly after
        // an outside request and while a payment that may have left waits to be checked (I checked it
        // ends that).
        if (Sending || ShowSendConfirm || ReviewHeld || SendNeedsCheck)
        {
            return;
        }

        SendResult = string.Empty;

        if (!IsReady)
        {
            SendResult = "The wallet is not ready yet.";
            return;
        }

        if (!_starting.IsCompleted)
        {
            SendResult = RestartingText; // a restart that waits for the refresh under way still reads as ready
            return;
        }

        if (WaitingForAddresses)
        {
            SendResult = WaitForAddressesText;
            return;
        }

        if (HoldsForScan)
        {
            SendResult = WaitForScanMessage;
            return;
        }

        if (!CanSpend)
        {
            SendResult = "This wallet is watch-only, so it cannot send.";
            return;
        }

        if (IsOffline)
        {
            SendResult = OfflineSendText;
            return;
        }

        // Every recipient needs a plausible address on this network and a valid amount.
        // monero-wallet-rpc stays the final authority; this catches wrong network and truncated paste
        // mistakes early.
        var destinations = new List<(string address, decimal xmr)>();
        var rows = new List<(string address, string amountText, string label)>
        {
            (SendAddress, SendAmountText, ExtraRecipients.Count > 0 ? "Recipient 1: " : string.Empty),
        };
        rows.AddRange(ExtraRecipients.Select(r => (r.Address, r.AmountText, r.Title + ": ")));
        foreach ((string address, string amountText, string label) in rows)
        {
            if (MoneroAddress.Problem(address, _secrets.Network) is { } problem)
            {
                SendResult = label + problem;
                return;
            }

            if (!XmrAmount.TryParse(amountText, out decimal amount, out string? amountError))
            {
                SendResult = label + (amountError ?? "Type a valid amount.");
                return;
            }

            destinations.Add((address.Trim(), amount));
        }

        decimal total = destinations.Sum(d => d.xmr);
        string[] chosen = ChosenCoinsForSend(out string? choiceProblem);
        if (choiceProblem is not null)
        {
            SendResult = choiceProblem;
            return;
        }

        if (chosen.Length > 0 && total > MoneroRpcClient.AtomicToXmr(ChosenAtomic))
        {
            SendResult = ChosenShortText();
            return;
        }

        if (total > UnlockedBalance)
        {
            string balance = HideBalances ? string.Empty : $" ({XmrAmount.Format(UnlockedBalance)} XMR)"; // hidden means hidden
            SendResult = $"That is more than your spendable balance{balance}. " +
                         "Part of the balance may still be maturing, and the network fee is added on top.";
            return;
        }

        // The checksum is checked before anything reaches wallet-rpc, so a mistyped character gets a plain message
        // rather than an RPC error.
        for (int i = 0; i < destinations.Count; i++)
        {
            if (MoneroAddress.ChecksumProblem(destinations[i].address, _secrets.Network) is { } invalid)
            {
                SendResult = rows[i].label + invalid;
                return;
            }
        }

        // The payer and the requester as they are now; the overlay describes what this prepare builds,
        // whatever changes on screen meanwhile.
        uint account = AccountIndex;
        MoneroWalletService backend = _wallet;
        string from = FromText();
        string requestSource = RequestSourceFor(destinations.Select(d => d.address));
        var request = CaptureRequest(destinations.Select(d => d.address).ToList());
        Sending = true;
        try
        {
            // Everything the transaction is built from is captured before the await. The overlay
            // shows only these captures, so nothing typed into the form during the prepare (the
            // fields stay editable) can make the display differ from what the transaction pays.
            uint priority = (uint)Math.Clamp(SendPriority, 0, 3);
            string prio = priority switch { 1 => "Low", 2 => "Medium", 3 => "High", _ => "Default" };

            _replacedAddresses.Clear();
            ClearConfirmCoins();
            (string? frozenWait, TransferResult? built) = await BuildWithFrozenCoinsAsync(
                () => FromChosenCoinsAsync<TransferResult>(account, chosen,
                    () => _wallet.PrepareSendAsync(destinations, account, priority, _cts.Token), MoneroWalletService.SpentBy),
                _cts.Token, chosenCoins: chosen.Length > 0);
            if (frozenWait is not null || built is null)
            {
                SendResult = frozenWait ?? "Xrypt could not build the payment.";
                return;
            }

            TransferResult prepared = built;
            if (SpendsListedCoin(_secrets.FrozenKeyImages, MoneroWalletService.SpentBy(prepared)))
            {
                SendResult = FrozenWhileBuilding;
                return;
            }

            await ShowSpentCoinsAsync(account, MoneroWalletService.SpentBy(prepared), chosen.Length > 0);
            if (destinations.Any(d => _replacedAddresses.Contains(d.address)))
            {
                SendResult = ReplacedWhileBuilding; // built for an address its contact no longer has
                return;
            }

            if (!CanStillBeSent(backend))
            {
                return;
            }

            _preparedTx = prepared;
            _preparedBy = backend;
            _preparedDestinations = destinations.Select(d => new SentDestination { Address = d.address, Amount = MoneroRpcClient.XmrToAtomic(d.xmr) }).ToList();
            _preparedAccount = account;
            _preparedAmount = total;
            ConfirmLines.Clear();
            for (int i = 0; i < destinations.Count; i++)
            {
                (string address, decimal xmr) = destinations[i];
                ConfirmLines.Add(new ConfirmLine(Who(address), address, $"{XmrAmount.Format(xmr)} XMR",
                    IsContact: _profile.ContactNameFor(address) is not null, Number: destinations.Count > 1 ? i + 1 : 0));
            }

            ConfirmHasSeveral = destinations.Count > 1;
            ConfirmFromText = from;
            ConfirmRequestSource = requestSource;
            ApplyCapturedRequest(request);
            ConfirmSendAddress = destinations.Count == 1 ? destinations[0].address : string.Empty;
            ConfirmRecipientName = destinations.Count == 1 ? _profile.ContactNameFor(destinations[0].address) ?? string.Empty : string.Empty;
            ConfirmLookalike = LookalikeWarningFor(destinations.Select(d => d.address).ToList());
            _lastRecipientAddress = destinations.Count == 1 ? destinations[0].address : string.Empty;

            decimal fee = MoneroRpcClient.AtomicToXmr(_preparedTx.Fee);
            string several = destinations.Count > 1 ? $" · {destinations.Count} recipients" : string.Empty;
            string coinsNote = chosen.Length > 0 ? " · only the coins you picked" : FrozenNote();
            SendSummary = $"{prio} priority{several}{coinsNote} · built and signed, not broadcast yet";
            ConfirmAmountText = $"{XmrAmount.Format(total)} XMR";
            SendFeeText = $"{XmrAmount.Format(fee)} XMR";
            SendTotalText = $"{XmrAmount.Format(total + fee)} XMR";
            SendFeeWarning = FeeWarning(fee, total);
            ShowSendConfirm = true;
        }
        catch (OperationCanceledException)
        {
            // the wallet locked or closed during the prepare, so there is nothing to report
        }
        catch (Exception ex)
        {
            _preparedTx = null;
            _preparedDestinations = null;
            ClearConfirmCoins();
            SendResult = "The transaction could not be prepared: " + Friendly(ex) + (chosen.Length > 0 ? ChosenHint(ex) : FrozenHint(ex));
        }
        finally
        {
            Sending = false;
        }
    }

    /// <summary>Builds the transactions of Send max, which send the entire spendable balance (do_not_relay)
    /// through the same review, confirm and relay flow as a normal send. It avoids guessing the fee
    /// when emptying a wallet; the overlay shows the exact amount and total fee.</summary>
    [RelayCommand]
    private async Task ReviewSendMaxAsync()
    {
        if (Sending || ShowSendConfirm || ReviewHeld || SendNeedsCheck)
        {
            return;
        }

        SendResult = string.Empty;

        if (!IsReady)
        {
            SendResult = "The wallet is not ready yet.";
            return;
        }

        if (!_starting.IsCompleted)
        {
            SendResult = RestartingText; // a restart that waits for the refresh under way still reads as ready
            return;
        }

        if (WaitingForAddresses)
        {
            SendResult = WaitForAddressesText;
            return;
        }

        if (HoldsForScan)
        {
            SendResult = WaitForScanMessage;
            return;
        }

        if (!CanSpend)
        {
            SendResult = "This wallet is watch-only, so it cannot send.";
            return;
        }

        if (IsOffline)
        {
            SendResult = OfflineSendText;
            return;
        }

        if (ExtraRecipients.Count > 0)
        {
            SendResult = "Send max pays one recipient. Remove the other recipients first.";
            return;
        }

        if (MoneroAddress.Problem(SendAddress, _secrets.Network) is { } problem)
        {
            SendResult = problem;
            return;
        }

        if (UnlockedBalance <= 0m)
        {
            SendResult = "Nothing can be spent at the moment.";
            return;
        }

        // Send max with picked coins sends exactly those coins; every other coin is kept out, as for a payment.
        string[] chosen = ChosenCoinsForSend(out string? choiceProblem);
        if (choiceProblem is not null)
        {
            SendResult = choiceProblem;
            return;
        }

        if (MoneroAddress.ChecksumProblem(SendAddress, _secrets.Network) is { } invalid)
        {
            SendResult = invalid;
            return;
        }

        string destination = SendAddress.Trim();
        uint account = AccountIndex;
        MoneroWalletService backend = _wallet;
        string from = FromText();
        string requestSource = RequestSourceFor(new[] { destination });
        var request = CaptureRequest([destination]);
        Sending = true;
        try
        {
            uint priority = (uint)Math.Clamp(SendPriority, 0, 3);

            _replacedAddresses.Clear();
            ClearConfirmCoins();
            (string? frozenWait, SweepAllResult? built) = await BuildWithFrozenCoinsAsync(
                () => FromChosenCoinsAsync<SweepAllResult>(account, chosen,
                    () => _wallet.PrepareSweepAllAsync(destination, account, priority, _cts.Token), MoneroWalletService.SpentBy),
                _cts.Token, chosenCoins: chosen.Length > 0);
            if (frozenWait is not null || built is null)
            {
                SendResult = frozenWait ?? "Xrypt could not build the payment.";
                return;
            }

            SweepAllResult sweep = built;
            if (SpendsListedCoin(_secrets.FrozenKeyImages, MoneroWalletService.SpentBy(sweep)))
            {
                SendResult = FrozenWhileBuilding;
                return;
            }

            await ShowSpentCoinsAsync(account, MoneroWalletService.SpentBy(sweep), chosen.Length > 0);
            if (_replacedAddresses.Contains(destination))
            {
                SendResult = ReplacedWhileBuilding;
                return;
            }

            if (!CanStillBeSent(backend))
            {
                return;
            }

            _preparedSweep = sweep;
            _preparedBy = backend;
            _preparedDestinations = [new SentDestination { Address = destination }];
            _preparedAccount = account;
            ConfirmFromText = from;
            ConfirmRequestSource = requestSource;
            ApplyCapturedRequest(request);
            ConfirmSendAddress = destination;
            ConfirmRecipientName = _profile.ContactNameFor(destination) ?? string.Empty;
            ConfirmLookalike = LookalikeWarning(destination);
            _lastRecipientAddress = destination;
            ConfirmHasSeveral = false;

            decimal amount = MoneroRpcClient.AtomicToXmr((ulong)sweep.AmountList.Sum(a => (decimal)a));
            decimal fee = MoneroRpcClient.AtomicToXmr((ulong)sweep.FeeList.Sum(f => (decimal)f));
            _preparedAmount = amount;
            ConfirmLines.Clear();
            ConfirmLines.Add(new ConfirmLine(Who(destination), destination, $"{XmrAmount.Format(amount)} XMR", IsContact: _profile.ContactNameFor(destination) is not null));

            string txNote = sweep.TxMetadataList.Count > 1 ? $" in {sweep.TxMetadataList.Count} transactions" : "";
            SendSummary = chosen.Length > 0
                ? $"Sending all of {SweptOfChosen(MoneroWalletService.SpentBy(sweep).Count, chosen.Length)}{txNote} · not broadcast yet"
                : $"Sending all spendable funds{txNote}{FrozenNote()} · not broadcast yet";
            ConfirmAmountText = $"{XmrAmount.Format(amount)} XMR";
            SendFeeText = $"{XmrAmount.Format(fee)} XMR";
            SendTotalText = $"{XmrAmount.Format(amount + fee)} XMR";
            SendFeeWarning = FeeWarning(fee, amount);
            ShowSendConfirm = true;
        }
        catch (OperationCanceledException)
        {
            // the wallet locked or closed during the prepare, so there is nothing to report
        }
        catch (Exception ex)
        {
            _preparedSweep = null;
            _preparedDestinations = null;
            ClearConfirmCoins();
            SendResult = "Sending everything could not be prepared: " + Friendly(ex) + (chosen.Length > 0 ? ChosenHint(ex) : FrozenHint(ex));
        }
        finally
        {
            Sending = false;
        }
    }

    /// <summary>Asks again, once a payment is built and before it is sent, what Review asked at the press, and says so when it
    /// no longer holds: <paramref name="backend"/>, which built it, still runs, and the scan is done.</summary>
    private bool CanStillBeSent(MoneroWalletService backend)
    {
        string? problem = !ReferenceEquals(backend, _wallet) || backend.BackendExited ? BuiltByOldBackendText
            : HoldsForScan ? "Nothing was sent. " + WaitForScanMessage
            : null;
        SendResult = problem ?? SendResult;
        return problem is null;
    }

    private string FromText() =>
        "From " + WalletName + (HasSeveralAccounts || AccountIndex != 0 ? " · " + (SelectedAccount?.Name ?? "Primary account") : string.Empty);

    /// <summary>Gets the confirmation note shown when the payment pays the address an outside request asked
    /// for: its claimed source, and that nobody vouches for it.</summary>
    private string RequestSourceFor(IEnumerable<string> addresses) =>
        _paymentRequestSource.Length > 0 && addresses.Contains(_paymentRequestAddress, StringComparer.Ordinal)
            ? "Arrived from outside Xrypt: " + _paymentRequestSource + ". Xrypt cannot confirm the sender, so check the address."
            : string.Empty;

    /// <summary>How long Send now waits after the confirmation appears, so a second click meant for Review,
    /// or one timed by another program, cannot land on it.</summary>
    internal static readonly TimeSpan ConfirmHoldTime = TimeSpan.FromMilliseconds(800);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSendReviewedPayment))]
    private bool _confirmHeld;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanSendReviewedPayment))]
    private bool _integratedWarningPending;

    public bool CanSendReviewedPayment => ShowSendConfirm && !ConfirmHeld && !IntegratedWarningPending;

    [RelayCommand]
    private void AcknowledgeIntegrated()
    {
        if (ShowSendConfirm && IntegratedWarningPending)
        {
            HoldConfirm();
            IntegratedWarningPending = false;
        }
    }

    private DispatcherTimer? _confirmHold;

    partial void OnShowSendConfirmChanged(bool value)
    {
        _confirmHold?.Stop();
        // Use the reviewed destinations, including sweep and multi-recipient sends, not the editable form.
        IntegratedWarningPending = value && _preparedDestinations?.Any(d => d.Address.Trim().Length == 106) == true;
        ConfirmHeld = value;
        OnPropertyChanged(nameof(CanSendReviewedPayment));
        if (value)
        {
            HoldConfirm();
        }
    }

    /// <summary>Handles window activation: Send now holds again while the confirmation shows, and Review holds while an
    /// outside request fills the form, so a click timed with the window coming forward cannot land on either.</summary>
    internal void WindowActivated()
    {
        if (ShowSendConfirm)
        {
            HoldConfirm();
        }
        else if (_paymentRequestSource.Length > 0 && PaymentRequestNote.Length > 0 && !Sending)
        {
            HoldReview();
        }
    }

    /// <summary>Handles Send now moving in the window while the confirmation shows (a callout above it closed, a late
    /// notice, a resize or a scroll): it holds again, so a click meant for what was under the pointer before, such as the
    /// second click of a double-click on a close button, cannot land on it.</summary>
    internal void SendNowMoved()
    {
        if (ShowSendConfirm)
        {
            HoldConfirm();
        }
    }

    /// <summary>Makes Send now ignore clicks for <see cref="ConfirmHoldTime"/> from now.</summary>
    private void HoldConfirm()
    {
        _confirmHold?.Stop();
        ConfirmHeld = true;
        _confirmHold = new DispatcherTimer { Interval = ConfirmHoldTime };
        _confirmHold.Tick += (_, _) =>
        {
            _confirmHold?.Stop();
            ConfirmHeld = false;
        };
        _confirmHold.Start();
    }

    /// <summary>Gets whether the fee is far out of proportion to the amount, or far above a usual fee whatever the
    /// amount, which usually means a faulty or hostile fee estimate from the node (or a unit mistake), so it is pointed
    /// out instead of clicked through out of habit. A large payment would otherwise hide an inflated fee below 1%.</summary>
    internal static string FeeWarning(decimal fee, decimal amount) =>
        amount > 0m && fee > 0.001m && fee > amount * 0.01m
            ? $"This fee is unusually high ({(fee / amount).ToString("P1", CultureInfo.InvariantCulture)} of the amount). Unless you picked a high priority deliberately, cancel and check your node."
            : fee > FeeCeiling
            ? $"This fee is unusually high ({XmrAmount.Format(fee)} XMR, many times a usual fee). Unless you picked a high priority deliberately, cancel and check your node."
            : string.Empty;

    /// <summary>The fee above which the review always warns: about a hundred times a usual fee.</summary>
    internal const decimal FeeCeiling = 0.01m;

    /// <summary>Places a prepared payment on the confirmation without a backend (for the checks).</summary>
    internal void PreparedForCheck(TransferResult prepared, List<SentDestination> to)
    {
        _preparedTx = prepared;
        _preparedBy = _wallet;
        _preparedDestinations = to;
        _preparedAccount = AccountIndex;
        ConfirmLines.Clear();
        foreach (SentDestination d in to)
        {
            ConfirmLines.Add(new ConfirmLine(Who(d.Address), d.Address, $"{XmrAmount.Format(d.Amount)} XMR", IsContact: _profile.ContactNameFor(d.Address) is not null));
        }

        ShowSendConfirm = true;
        ConfirmHeld = false;
    }

    /// <summary>Places a prepared Send max to <paramref name="address"/> on the confirmation without a backend (for the
    /// checks).</summary>
    internal void PreparedForCheck(SweepAllResult prepared, string address)
    {
        PreparedForCheck(new TransferResult(), [new SentDestination { Address = address }]);
        (_preparedTx, _preparedSweep) = (null, prepared);
    }

    /// <summary>Cancels by discarding the prepared transactions, which were never
    /// broadcast.</summary>
    [RelayCommand]
    private void CancelSend()
    {
        ShowSendConfirm = false;
        _preparedTx = null;
        _preparedSweep = null;
        _preparedDestinations = null;
        _preparedBy = null;
        ConfirmSendAddress = string.Empty;
        ConfirmRecipientName = string.Empty;
        ConfirmLookalike = string.Empty;
        ClearConfirmRequest();
        ConfirmLines.Clear();
        SendFeeWarning = string.Empty;
        ClearConfirmCoins();
        _preparedAmount = 0m;
    }

    /// <summary>The second step, after explicit confirmation: broadcasts the transactions already
    /// built. The fee shown in the overlay is part of them and cannot change.</summary>
    [RelayCommand]
    private async Task ConfirmSendAsync()
    {
        if (!CanSendReviewedPayment)
        {
            return; // Enter was pressed the moment the confirmation appeared
        }

        if (_preparedBy is { } builtBy && !CanStillBeSent(builtBy))
        {
            CancelSend();
            return;
        }

        // Knowledge has grown since the review (account addresses and payees load in the background), so a
        // lookalike that only appears now is shown to the user first, and the button waits again briefly.
        string lookalike = LookalikeWarningFor(ConfirmLines.Select(l => l.Address).ToList());
        if (lookalike.Length > 0 && lookalike != ConfirmLookalike)
        {
            ConfirmLookalike = lookalike;
            HoldConfirm();
            return;
        }

        ShowSendConfirm = false;
        SendFeeWarning = string.Empty;
        TransferResult? prepared = _preparedTx;
        SweepAllResult? sweep = _preparedSweep;
        List<SentDestination> paid = _preparedDestinations ?? [];
        _preparedBy = null;
        _preparedTx = null;
        _preparedSweep = null;
        _preparedDestinations = null;

        if (sweep is not null)
        {
            await ConfirmSweepAsync(sweep, paid.FirstOrDefault()?.Address ?? string.Empty);
            return;
        }

        if (prepared is null)
        {
            // Nothing is ever sent unseen, and an explicitly clicked confirmation must never look
            // like a send.
            SendResult = "Nothing was broadcast, because the prepared transaction was gone. " +
                         "Review the payment again.";
            return;
        }

        Sending = true;
        Relaying = true;
        string notKept = string.Empty;
        try
        {
            // The proof key of the payment and its recipients go into the vault before anything is broadcast (the
            // wallet file that also holds them is shredded at a lock), marked as needing a check until the
            // broadcast returns, so a lock or crash in between brings the warning back on the next wallet screen.
            // Without that record nothing is broadcast.
            if (await KeepPaymentsAsync([(prepared.TxHash, prepared.TxKey, paid)], _preparedAccount) is { Kept: false } refused)
            {
                SendResult = refused.Note;
                return;
            }

            notKept = SecureProofNote;
            string txHash = await _wallet.RelaySendAsync(prepared.TxMetadata, _cts.Token);
            await SettleAsync([prepared.TxHash]);
            decimal fee = MoneroRpcClient.AtomicToXmr(prepared.Fee);
            string several = ConfirmLines.Count > 1 ? $" to {ConfirmLines.Count} recipients" : string.Empty;
            SendResult = $"{XmrAmount.Format(_preparedAmount)} XMR sent{several}";
            SendResultDetail = $"Network fee {XmrAmount.Format(fee)} XMR. Confirmation takes about 2 minutes; " +
                               "your change can be spent again after 10 confirmations (about 20 minutes)." + notKept;
            SendOutcome = SendOutcome.Sent;

            // Shows the transaction key so the payment can be proven on an explorer.
            LastTxId = string.IsNullOrWhiteSpace(txHash) ? prepared.TxHash : txHash;
            LastTxKey = prepared.TxKey;
            HasLastTx = !string.IsNullOrWhiteSpace(LastTxId);
            OfferSaveRecipient = !IsSecureWallet && _lastRecipientAddress.Length > 0 && _profile.ContactNameFor(_lastRecipientAddress) is null; // the vault learns nothing about payments of a secure wallet

            ClearSendForm();
            await SoftRefreshAsync();
        }
        catch (OperationCanceledException)
        {
            // The broadcast request may have reached the network before the cancellation.
            SendResult = "The send was cut off, and the transaction might still have been broadcast. " +
                         LookFor([prepared.TxHash]) + " before you send again.";
            SendResultDetail = notKept.Trim();
            SendOutcome = SendOutcome.NeedsCheck;
        }
        catch (Exception ex)
        {
            // The message favors accuracy over reassurance, since a relay that looks failed may still have reached the
            // network, and retrying too early can pay twice with a second transaction. The
            // transaction ID makes "check History" actionable.
            SendResult = "Broadcasting failed: " + Friendly(ex) +
                         " The transaction may or may not have reached the network. " + LookFor([prepared.TxHash]) + " before you send again.";
            SendResultDetail = notKept.Trim();
            SendOutcome = SendOutcome.NeedsCheck;
        }
        finally
        {
            if (Relaying)
            {
                await SettleAsync([]); // not certainly broadcast, so its mark stays
            }

            ConfirmSendAddress = string.Empty;
            ConfirmRecipientName = string.Empty;
            ConfirmLookalike = string.Empty;
            ClearConfirmRequest();
            ConfirmLines.Clear();
            ClearConfirmCoins();
            _preparedAmount = 0m;
            Sending = false;
        }
    }

    /// <summary>Clears the needs-check mark in the vault for payments whose broadcast returned, and ends <see
    /// cref="Relaying"/>. The save is requested before the flag goes, so a lock waiting on the flag closes the
    /// session only after this write. A failed save leaves the mark in the vault, which means a needless warning
    /// after the next unlock, never a missing one. The same save drops what a send-all never handed over.</summary>
    private async Task SettleAsync(IEnumerable<string> broadcast)
    {
        bool changed = ForgetPartsNotHandedOver();
        foreach (string txId in broadcast)
        {
            if (_secrets.Payments.TryGetValue(txId.ToLowerInvariant(), out SentPayment? p) && p.NeedsCheck)
            {
                p.NeedsCheck = false;
                changed = true;
            }
        }

        Task<string?> saved = changed ? SaveProfileAsync() : Task.FromResult<string?>(null);
        Relaying = false;
        try
        {
            await saved;
        }
        catch (Exception)
        {
            // Treated like a failed save: the mark stays in the vault. Not logged, because the log never
            // mentions a payment.
        }
    }

    /// <summary>The payments recorded before the send-all being broadcast, or null when none is.</summary>
    private Dictionary<string, SentPayment>? _beforeSweep;

    /// <summary>The transactions of the last send-all that were handed to monero-wallet-rpc, in order.</summary>
    private List<string> _handedOver = [];

    /// <summary>Takes the transactions of a cut-off send-all that were never handed to monero-wallet-rpc out of the record, which
    /// is then what it would be had only the others been recorded: an older payment that made room for them is back. Returns
    /// whether the record changed. The caller saves it, and until then the vault keeps every mark.</summary>
    private bool ForgetPartsNotHandedOver()
    {
        if (_beforeSweep is not { } before)
        {
            return false;
        }

        _beforeSweep = null;
        List<(string Id, SentPayment Paid)> handed = _handedOver.Select(id => id.ToLowerInvariant())
            .Where(_secrets.Payments.ContainsKey).Select(id => (id, _secrets.Payments[id])).ToList();
        if (_secrets.Payments.Keys.Count(id => !before.ContainsKey(id)) == handed.Count)
        {
            return false;
        }

        _secrets.Payments = before;
        foreach ((string id, SentPayment paid) in handed)
        {
            _secrets.RecordPayment(id, paid);
        }

        return true;
    }

    /// <summary>Stores the proof key and recipients of each payment, and the account it is paid from when that is known, in
    /// the vault (see <see cref="WalletCredentials.Payments"/>), marked as needing a check, and saves. Returns whether every payment was
    /// stored; when not, the note says why nothing was sent, and the caller broadcasts nothing (fail closed), because
    /// the key cannot be computed again and without the mark a lock during the broadcast would leave no warning. A
    /// payment that could not be saved is not kept in memory either, because it would ride along on every later save
    /// and make each one fail in a full vault.</summary>
    private async Task<(bool Kept, string Note)> KeepPaymentsAsync(
        IReadOnlyList<(string TxId, string TxKey, List<SentDestination> To)> payments, uint? account = null)
    {
        var before = new Dictionary<string, SentPayment>(_secrets.Payments, StringComparer.Ordinal);
        bool all = payments.Count > 0;
        foreach ((string txId, string txKey, List<SentDestination> to) in payments)
        {
            all &= _secrets.RecordPayment(txId, new SentPayment
            {
                TxKey = txKey,
                Destinations = to.Select(d => new SentDestination { Address = d.Address, Amount = d.Amount }).ToList(),
                NeedsCheck = true,
                Account = account,
                Time = NowForCheck().ToUnixTimeSeconds(),
            });
        }

        if (!all)
        {
            _secrets.Payments = before;
            return (false, NotRecordedText);
        }

        if (await SaveProfileAsync() is { } error)
        {
            _secrets.Payments = before;
            return (false, "Nothing was sent, because the vault could not record this payment. " + error +
                           " Make room in the vault or fix the problem, then review the payment again.");
        }

        return (true, string.Empty);
    }

    /// <summary>Said when monero-wallet-rpc gave no valid transaction ID or proof key for a payment.</summary>
    internal const string NotRecordedText =
        "Nothing was sent, because monero-wallet-rpc gave no valid proof key for this payment, so the vault could not record it. Review the payment again.";

    private void ClearSendForm()
    {
        SendAddress = string.Empty;
        SendAmountText = string.Empty;
        _payee = null;
        SelectedSendContact = null;
        ClearPaymentRequestNote();
        _paymentRequestSource = string.Empty;
        _paymentRequestSpeaker = string.Empty;
        _paymentRequestAddress = string.Empty;
        _outsideAmountText = string.Empty;
        _linkAmountText = _linkAmountAddress = string.Empty;
        foreach (RecipientRow row in ExtraRecipients)
        {
            row.PropertyChanged -= OnRecipientChanged; // a clear does not say which rows went
        }

        ExtraRecipients.Clear(); // also raises the warning change
        OnPropertyChanged(nameof(HasExtraRecipients));
        ChoosingCoins = false; // the picked coins belonged to this form
    }

    /// <summary>Broadcasts every transaction of a confirmed send-all, in order. After a failure
    /// partway through it reports how many transactions went out and which one is in doubt, and never presents an
    /// ambiguous state as a clean failure.</summary>
    private async Task ConfirmSweepAsync(SweepAllResult sweep, string destination)
    {
        Sending = true;
        Relaying = true;
        int relayed = 0;
        string notKept = string.Empty;
        var broadcast = new List<string>();
        CancellationToken ct = _cts.Token; // read once, because the source is disposed after the lock while the token stays usable
        List<string> handed = _handedOver = [];
        _beforeSweep = new Dictionary<string, SentPayment>(_secrets.Payments, StringComparer.Ordinal);
        string Rest() => handed.Count < sweep.TxMetadataList.Count ? " The rest was not sent." : string.Empty;
        try
        {
            // Every transaction of the send-all, with its key and what it pays, is stored before the first one
            // is broadcast, so a full vault cannot stop it halfway. Without that record nothing is broadcast.
            if (await KeepPaymentsAsync(sweep.TxHashList.Select((txid, i) => (txid,
                    i < sweep.TxKeyList.Count ? sweep.TxKeyList[i] : string.Empty,
                    new List<SentDestination> { new() { Address = destination, Amount = i < sweep.AmountList.Count ? sweep.AmountList[i] : 0 } })).ToList(), _preparedAccount)
                is { Kept: false } refused)
            {
                SendResult = refused.Note;
                return;
            }

            notKept = SecureProofNote;
            for (int i = 0; i < sweep.TxMetadataList.Count; i++)
            {
                ct.ThrowIfCancellationRequested(); // after a lock the rest is not handed over
                handed.Add(sweep.TxHashList[i]);
                string txHash = await _wallet.RelaySendAsync(sweep.TxMetadataList[i], ct);
                if (string.IsNullOrWhiteSpace(txHash) && i < sweep.TxHashList.Count)
                {
                    txHash = sweep.TxHashList[i];
                }

                relayed++;
                if (i < sweep.TxHashList.Count)
                {
                    broadcast.Add(sweep.TxHashList[i]);
                }

                LastTxId = txHash;
                LastTxKey = i < sweep.TxKeyList.Count ? sweep.TxKeyList[i] : string.Empty;
            }

            await SettleAsync(broadcast);
            HasLastTx = !string.IsNullOrWhiteSpace(LastTxId);
            decimal fee = MoneroRpcClient.AtomicToXmr((ulong)sweep.FeeList.Sum(f => (decimal)f));
            string txNote = relayed > 1 ? $" in {relayed} transactions" : "";
            SendResult = $"{XmrAmount.Format(_preparedAmount)} XMR sent in full{txNote}";
            SendResultDetail = $"Total network fee {XmrAmount.Format(fee)} XMR. Confirmation takes about 2 minutes." + notKept;
            SendOutcome = SendOutcome.Sent;
            OfferSaveRecipient = !IsSecureWallet && _lastRecipientAddress.Length > 0 && _profile.ContactNameFor(_lastRecipientAddress) is null; // the vault learns nothing about payments of a secure wallet
            ClearSendForm();
            await SoftRefreshAsync();
        }
        catch (OperationCanceledException) when (handed.Count == relayed && relayed < sweep.TxMetadataList.Count)
        {
            // A lock came between two transactions, so none is in doubt.
            SendResult = $"Sending everything was cut off. {relayed} of {sweep.TxMetadataList.Count} transactions went out, and the rest was not sent.";
        }
        catch (Exception ex) when (ex is not OperationCanceledException || relayed > 0)
        {
            string done = relayed == 0
                ? "No transaction is confirmed as sent, but the first one might still have reached the network."
                : $"{relayed} of {sweep.TxMetadataList.Count} transactions went out before it failed" + (handed.Count > relayed ? ", and the next one might still have reached the network." : ".");
            List<string> unsure = handed.Skip(relayed).ToList();
            SendResult = $"Sending everything was cut off: {Friendly(ex)} {done}{Rest()} {LookFor(unsure.Count > 0 ? unsure : sweep.TxHashList)} before you send again: " +
                         "running it again too early can clash with the transactions already sent.";
            SendResultDetail = notKept.Trim();
            SendOutcome = SendOutcome.NeedsCheck;
        }
        catch (OperationCanceledException)
        {
            // The same accuracy as the single send path: the relay in progress (relayed == 0 here;
            // a cancel after a successful relay is handled above) may have reached the network.
            // Points to the first prepared transaction ID when there is one.
            SendResult = $"Sending everything was cut off, and a transaction might still have been broadcast.{Rest()} " +
                         LookFor([sweep.TxHashList[0]]) + " before you send everything again.";
            SendResultDetail = notKept.Trim();
            SendOutcome = SendOutcome.NeedsCheck;
        }
        finally
        {
            if (Relaying)
            {
                await SettleAsync(broadcast); // those that went out; the one in doubt keeps its mark
            }

            ConfirmSendAddress = string.Empty;
            ConfirmRecipientName = string.Empty;
            ConfirmLookalike = string.Empty;
            ClearConfirmRequest();
            ConfirmLines.Clear();
            ClearConfirmCoins();
            _preparedAmount = 0m;
            Sending = false;
        }
    }

    /// <summary>Handles Pay from the Contacts tab: fills the form with that contact and its current
    /// address, even when the form already had it picked. While a payment that may have left waits to be
    /// checked, the Send tab shows that warning instead and the form stays unchanged.</summary>
    internal void PayContact(ContactRow contact)
    {
        if (SendNeedsCheck)
        {
            SelectedTab = 1;
            return;
        }

        SendResult = string.Empty;
        _payee = contact;
        SendAddress = contact.Address;
        SelectedSendContact = contact;
        SelectedTab = 1;
    }
}
