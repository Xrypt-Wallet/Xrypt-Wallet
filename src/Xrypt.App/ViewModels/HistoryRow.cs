using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>One line of the History list, with everything the view needs computed up front as plain
/// one-way strings. Clicking a row shows its details and lets the user edit its note.</summary>
public sealed partial class HistoryRow : ObservableObject
{
    /// <summary>The number of confirmations after which an incoming output can be spent.</summary>
    public const ulong UnlockConfirmations = 10;

    /// <summary>Mined coins (solo or P2Pool payouts arrive as coinbase outputs, which wallet-rpc reports with
    /// type "block") unlock only after 60 blocks: CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW.</summary>
    public const ulong MinedUnlockConfirmations = 60;

    /// <summary>Gets the confirmations needed before the outputs of this entry are
    /// spendable.</summary>
    public static ulong ConfirmationsToUnlock(TransferEntry entry) =>
        entry.Type == "block" ? MinedUnlockConfirmations : UnlockConfirmations;

    /// <summary>The type of a row for a payment the vault recorded and the node does not list. wallet-rpc has none like
    /// it.</summary>
    internal const string Unseen = "unseen";

    /// <summary>What wallet-rpc calls a payment it sent when its node has not had it for some minutes. The node may have dropped
    /// it or hide it, and another node can still have it, so here it is one that the node does not list.</summary>
    internal const string Failed = "failed";

    /// <summary>Returns whether <paramref name="amount"/> can be one. wallet-rpc works out what a payment sent by subtracting,
    /// and when it did not know every coin of it the result can fall below zero, which reads as a number just short of 2^64.
    /// Half of that, more than nine million XMR, is far above any payment.</summary>
    internal static bool IsKnown(ulong amount) => amount <= long.MaxValue;

    private const string Masked = "●●●●●";

    /// <summary>The last Unix time with a date (9999-12-31 23:59:59 UTC).</summary>
    private const ulong MaxTimestamp = 253_402_300_799UL;

    /// <param name="entry">The transfer as wallet-rpc reports it.</param> <param name="walletHeight">The scanned
    /// height of the wallet, for confirmations.</param> <param name="hideAmounts">Whether amounts are masked.</param>
    /// <param name="note">The user note for this transaction.</param> <param name="receivedAt">For incoming transfers,
    /// the name of the receiving address ("Main address", a label, and so on).</param> <param name="destinations">For
    /// outgoing transfers, one line per recipient (contact name or short address, amount).</param> <param
    /// name="labels">The label chips of the list: the receiving address name, or who was paid.</param> <param
    /// name="balanceText">The account balance after this transaction, as the Balance column shows it.</param>
    public HistoryRow(TransferEntry entry, ulong walletHeight, bool hideAmounts,
        string note = "", string receivedAt = "", IReadOnlyList<string>? destinations = null,
        IReadOnlyList<string>? labels = null, string balanceText = "")
    {
        Labels = labels ?? Array.Empty<string>();
        BalanceText = balanceText;
        Entry = entry;

        // "block" is a mining payout, so the money comes in.
        IsIncoming = entry.Type is "in" or "pool" or "block";
        IsPending = entry.Type is "pool" or "pending";
        IsUnseen = entry.Type is Unseen or Failed;
        Title = entry.Type switch
        {
            "in" => "Received",
            "out" => "Sent",
            "pool" => "Incoming",
            "pending" => "Sending",
            "block" => "Mining payout",
            Unseen or Failed => "Not seen",
            _ => entry.Type,
        };

        string sign = IsIncoming ? "+" : "−";
        bool known = IsKnown(entry.Amount);
        AmountText = hideAmounts ? Masked : known ? $"{sign}{XmrAmount.Format(entry.Amount)} XMR" : "amount unknown";
        LedgerAmountText = hideAmounts ? Masked : known ? $"{sign}{XmrAmount.Format(entry.Amount)}" : "unknown";
        FeeText = !IsIncoming && entry.Fee > 0 && !hideAmounts ? $"fee {XmrAmount.Format(entry.Fee)}" : string.Empty;

        // The time comes from the node, and one past the year 9999 has no date, so it is shown as unknown instead of
        // throwing (which would leave the list empty).
        bool dated = entry.Timestamp is > 0 and <= MaxTimestamp;
        _when = entry.Timestamp == 0
            ? "just now"
            : dated ? DateTimeOffset.FromUnixTimeSeconds((long)entry.Timestamp).ToLocalTime().ToString("MMM d, yyyy · HH:mm", CultureInfo.InvariantCulture)
            : "date unknown";
        DateText = entry.Timestamp == 0
            ? "just now"
            : dated ? DateTimeOffset.FromUnixTimeSeconds((long)entry.Timestamp).ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
            : string.Empty;

        // The two-line row: who or which address, then the date, the note and, while still short of them, the
        // confirmations
        Who = Labels.Count > 0 ? string.Join(", ", Labels) : string.Empty;

        ShortTxId = entry.TxId.Length > 20 ? $"{entry.TxId[..8]}…{entry.TxId[^8..]}" : entry.TxId;
        ReceivedAt = receivedAt;
        Destinations = destinations ?? Array.Empty<string>();
        FeeLine = entry.Fee > 0 && !IsIncoming ? (hideAmounts ? Masked : XmrAmount.Format(entry.Fee) + " XMR") : string.Empty;
        _note = note;
        _noteDraft = note;
        SetHeight(walletHeight);
    }

    /// <summary>Updates what the row says about its confirmations for a new scanned height of the wallet, in place, so the
    /// list keeps its scroll position and the open row stays open.</summary>
    internal void SetHeight(ulong walletHeight)
    {
        TransferEntry entry = Entry;
        bool unconfirmed = entry.Type is "pool" or "pending" || entry.Height == 0;
        Confirmations = unconfirmed || walletHeight < entry.Height ? 0 : walletHeight - entry.Height;
        ulong toUnlock = ConfirmationsToUnlock(entry);

        // An incoming output its sender gave an unlock time stays locked after the usual confirmations (wallet-rpc
        // reports it as locked), so it gets no check mark. A mining payout's unlock time is its usual window, counted
        // above. A payment in the mempool that the node saw spent twice may never be mined, and says so.
        bool timeLocked = entry.Type == "in" && !unconfirmed && entry.Locked && entry.UnlockTime != 0 && Confirmations >= toUnlock;
        string waiting = IsUnseen ? "not seen at this node" : entry.DoubleSpendSeen ? "waiting to be mined, double spend seen" : "waiting to be mined";
        IsUnlocked = !unconfirmed && !IsPending && Confirmations >= toUnlock && !timeLocked;
        StatusTip = IsUnseen ? "The wallet does not see this payment at its node. It may still arrive."
            : unconfirmed ? (entry.DoubleSpendSeen ? "Waiting to be mined. The node saw another transaction spend the same coins, so this one may never be mined." : "Waiting to be mined")
            : timeLocked ? "Mined, but locked by its sender: it cannot be spent yet"
            : IsUnlocked ? "Confirmed"
            : $"Confirming: {Confirmations}/{toUnlock} confirmations";
        Subtitle = unconfirmed
            ? $"{_when} · {waiting}"
            : timeLocked
            ? $"{_when} · locked by its sender"
            : Confirmations < toUnlock
                ? $"{_when} · {Confirmations}/{toUnlock} confirmations"
                : $"{_when} · block {entry.Height.ToString("N0", CultureInfo.InvariantCulture)}";

        State = unconfirmed ? waiting
            : timeLocked ? "locked by its sender"
            : Confirmations < toUnlock ? $"{Confirmations}/{toUnlock} confirmations"
            : string.Empty;
        ConfirmationsText = IsUnseen
            ? "Not seen at this node. It may still arrive, so look up the transaction ID in a block explorer before you pay again."
            : unconfirmed
            ? (entry.DoubleSpendSeen ? "Not mined yet (in the mempool). The node saw a double spend of it." : "Not mined yet (in the mempool)")
            : $"{Confirmations.ToString("N0", CultureInfo.InvariantCulture)} confirmation{(Confirmations == 1 ? "" : "s")} · block {entry.Height.ToString("N0", CultureInfo.InvariantCulture)}"
              + (timeLocked ? " · locked by its sender" : string.Empty);
    }

    private readonly string _when;

    /// <summary>Gets what the second line of the two-line row says about the confirmations (empty once settled).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Detail))]
    private string _state = string.Empty;

    /// <summary>Gets the name in the two-line row: who was paid or which address received (empty when
    /// unknown).</summary>
    public string Who { get; }

    public bool HasWho => Who.Length > 0;

    /// <summary>Gets the second line of the two-line row, such as "Mar 14, 2030 · 14:32 · rent · 3/10 confirmations".
    /// The confirmations appear only while the row lacks the ones it needs; a row that waits, or that the node does
    /// not list, says so instead.</summary>
    public string Detail => string.Join(" · ", new[] { _when, Note, State }.Where(s => s.Length > 0));

    public TransferEntry Entry { get; }

    public string TxId => Entry.TxId;

    [ObservableProperty] private ulong _confirmations;

    public bool IsIncoming { get; }

    public bool IsOutgoing => !IsIncoming;

    public bool IsPending { get; }

    /// <summary>Gets whether this wallet sent the payment and the node does not list it.</summary>
    public bool IsUnseen { get; }

    public bool IsSettled => !IsPending;

    /// <summary>Gets whether it is in a block with the confirmations needed to spend it (a check mark in
    /// the list).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsConfirming))]
    private bool _isUnlocked;

    /// <summary>Gets whether it is in a block but still short of those confirmations (a clock in the list, as
    /// for pending).</summary>
    public bool IsConfirming => !IsUnlocked;

    /// <summary>Gets the meaning of the status glyph, for its tooltip.</summary>
    [ObservableProperty] private string _statusTip = string.Empty;

    /// <summary>Gets "2030-03-14 14:32" in local time, for the Date column.</summary>
    public string DateText { get; }

    /// <summary>Gets the Labels column: the receiving address name, or who was paid.</summary>
    public IReadOnlyList<string> Labels { get; }

    /// <summary>Gets the In column: the amount when money came in, otherwise empty.</summary>
    public string IncomingText => IsIncoming ? AmountText : string.Empty;

    /// <summary>Gets the Out column: the amount when money went out, otherwise
    /// empty.</summary>
    public string OutgoingText => IsIncoming ? string.Empty : AmountText;

    /// <summary>Gets the amount for the In or Out cell of the ledger, without the unit like the Balance column,
    /// so twelve decimals fit (the details repeat it in full with the unit).</summary>
    public string LedgerAmountText { get; }

    public string LedgerIncomingText => IsIncoming ? LedgerAmountText : string.Empty;

    public string LedgerOutgoingText => IsIncoming ? string.Empty : LedgerAmountText;

    /// <summary>Gets the Balance column: the account balance after this transaction.</summary>
    public string BalanceText { get; }

    public string Title { get; }

    [ObservableProperty] private string _subtitle = string.Empty;

    public string AmountText { get; }

    public string FeeText { get; }

    public bool HasFee => FeeText.Length > 0;

    /// <summary>Gets the short transaction ID, with the fee for outgoing transactions.</summary>
    public string DetailText => HasFee ? $"{ShortTxId}  ·  {FeeText}" : ShortTxId;

    public string ShortTxId { get; }

    // ---- details (shown when the row is expanded) ----

    [ObservableProperty] private string _confirmationsText = string.Empty;

    /// <summary>Gets the receiving address name for an incoming transfer.</summary>
    public string ReceivedAt { get; }

    public bool HasReceivedAt => ReceivedAt.Length > 0;

    /// <summary>Gets the destinations of an outgoing transfer (known only to the sending
    /// wallet).</summary>
    public IReadOnlyList<string> Destinations { get; }

    public bool HasDestinations => Destinations.Count > 0;

    public string FeeLine { get; }

    public bool HasFeeLine => FeeLine.Length > 0;

    [ObservableProperty] private bool _isExpanded;

    /// <summary>Gets or sets the saved note, shown below the title.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNote))]
    [NotifyPropertyChangedFor(nameof(Detail))]
    private string _note;

    /// <summary>Gets or sets the note being edited in the details.</summary>
    [ObservableProperty] private string _noteDraft;

    public bool HasNote => Note.Length > 0;

    /// <summary>Gets the text the history search matches against.</summary>
    public bool Matches(string query) =>
        query.Length == 0
        || TxId.Contains(query, StringComparison.OrdinalIgnoreCase)
        || Note.Contains(query, StringComparison.OrdinalIgnoreCase)
        || Title.Contains(query, StringComparison.OrdinalIgnoreCase)
        || ReceivedAt.Contains(query, StringComparison.OrdinalIgnoreCase)
        || AmountText.Contains(query, StringComparison.OrdinalIgnoreCase)
        || Destinations.Any(d => d.Contains(query, StringComparison.OrdinalIgnoreCase))
        || Labels.Any(l => l.Contains(query, StringComparison.OrdinalIgnoreCase));
}
