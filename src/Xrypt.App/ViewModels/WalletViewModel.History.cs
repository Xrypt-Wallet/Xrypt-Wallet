using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

public sealed partial class WalletViewModel
{
    /// <summary>Gets the rows shown in the History list, rebuilt and filtered from <see
    /// cref="_entries"/>.</summary>
    public ObservableCollection<HistoryRow> History { get; } = new();

    /// <summary>The raw transfers from the last fetch, the source for both the rows and the CSV
    /// export.</summary>
    private IReadOnlyList<TransferEntry> _entries = Array.Empty<TransferEntry>();

    /// <summary>Gets whether the History tab is empty because no history exists.</summary>
    [ObservableProperty] private bool _hasHistory;

    /// <summary>Gets whether history exists but the filter or search hides all of it.</summary>
    [ObservableProperty] private bool _noHistoryMatches;

    /// <summary>Gets or sets the filter: 0 all, 1 incoming, 2 outgoing, 3 pending.</summary>
    [ObservableProperty] private int _historyFilter;

    [ObservableProperty] private string _historySearch = string.Empty;

    [ObservableProperty] private string _historyNotice = string.Empty;

    /// <summary>Gets whether the detailed ledger (Settings, Appearance) replaces the two-line
    /// rows.</summary>
    [ObservableProperty] private bool _historyDetailed = AppServices.Instance.Settings.HistoryDetailed;

    private void OnHistoryLayoutChanged() =>
        Avalonia.Threading.Dispatcher.UIThread.Post(() => HistoryDetailed = AppServices.Instance.Settings.HistoryDetailed);

    partial void OnHistoryFilterChanged(int value) => RebuildHistoryRows();

    partial void OnHistorySearchChanged(string value) => RebuildHistoryRows();

    /// <summary>Replaces the transfer list (also used by the UI previews).</summary>
    internal void SetHistory(IReadOnlyList<TransferEntry> entries)
    {
        IReadOnlyList<TransferEntry> before = _entries;
        _entries = WithKeptDestinations(WithOwnPayments(entries));
        try
        {
            RebuildHistoryRows();
        }
        catch
        {
            // The list stays as it was, and the next refresh compares against what is shown, so it tries again.
            _entries = before;
            throw;
        }
    }

    /// <summary>
    /// Shows a payment the vault records as sent for what it is. Until the scan has found the coins it spent, wallet-rpc
    /// knows it only by its change and reports that as an arrival. Such a row becomes the payment, waiting for its block,
    /// with the amount and the recipients recorded for it. A payment that really arrives, in another account of this
    /// wallet, stays one. When the scan had found some of the coins it spent and not others, wallet-rpc lists it as sent and
    /// works its amount out from those it knew, which gives too little, or less than nothing, and keeps that. So a payment
    /// listed as sent takes the amount recorded for it as well.
    /// </summary>
    private IReadOnlyList<TransferEntry> WithOwnPayments(IReadOnlyList<TransferEntry> entries)
    {
        foreach (TransferEntry e in entries.Where(IsSentRow))
        {
            if (_secrets.Payments.TryGetValue(e.TxId.ToLowerInvariant(), out SentPayment? sent) && AmountSent(sent, e.SubaddrIndex.Major) is { } amount)
            {
                e.Amount = amount;
            }
        }

        SentPayment? OwnPayment(TransferEntry e) =>
            e.Type == "pool" && _secrets.Payments.TryGetValue(e.TxId.ToLowerInvariant(), out SentPayment? p) && p.Destinations.Count > 0
            && (p.Account is { } from ? from == e.SubaddrIndex.Major : p.Destinations.All(d => d.Amount != e.Amount))
                ? p : null;

        if (!entries.Any(e => OwnPayment(e) is not null))
        {
            return entries;
        }

        var listed = entries.Where(e => e.Type is not ("in" or "pool" or "block")).Select(e => e.TxId).ToHashSet(StringComparer.Ordinal);
        var shown = new List<TransferEntry>(entries.Count);
        foreach (TransferEntry e in entries)
        {
            if (OwnPayment(e) is not { } paid)
            {
                shown.Add(e);
            }
            else if (listed.Add(e.TxId)) // otherwise it already has its row
            {
                shown.Add(new TransferEntry
                {
                    TxId = e.TxId,
                    Type = "pending",
                    Amount = AmountSent(paid, e.SubaddrIndex.Major) ?? 0,
                    Fee = e.Fee,
                    Timestamp = e.Timestamp,
                    SubaddrIndex = new SubaddressIndex { Major = e.SubaddrIndex.Major },
                    DoubleSpendSeen = e.DoubleSpendSeen,
                    Locked = e.Locked,
                });
            }
        }

        return shown;
    }

    /// <summary>Returns what a recorded payment took out of <paramref name="account"/>: what it paid, less what went to
    /// addresses of that same account, which never left it (wallet-rpc does not count that as sent either). Returns null when
    /// the record does not say.</summary>
    private ulong? AmountSent(SentPayment paid, uint account)
    {
        bool StaysIn(string address) => (account == 0 && address == PrimaryAddress)
                                        || (account == AccountIndex && Addresses.Any(own => own.Address == address));
        return paid.Destinations.Count == 0 || paid.Destinations.Any(d => d.Amount == 0) ? null
            : paid.Destinations.Where(d => !StaysIn(d.Address)).Aggregate(0UL, (sum, d) => unchecked(sum + d.Amount));
    }

    // ------------------------------------------------------------------ payments the node does not list

    /// <summary>The recorded payments that no account of this wallet lists (transaction ids), as of the last refresh after
    /// the scan. The node may have dropped one, never have got it, or hide it, or wallet-rpc lost sight of it when its block was
    /// replaced. Its coins then count as unspent, and only the vault knows that it was made.</summary>
    private HashSet<string> _unseen = new(StringComparer.Ordinal);

    /// <summary>The recorded payments another account lists, and the height they were found at.</summary>
    private (ulong Height, HashSet<string> TxIds) _seenElsewhere = (0, []);

    /// <summary>The missing payments whose notice the user closed in this session.</summary>
    private readonly HashSet<string> _unseenClosed = new(StringComparer.Ordinal);

    /// <summary>Gets the notice on the Send tab about payments the node does not list; empty when there is none.</summary>
    [ObservableProperty] private string _unseenNotice = string.Empty;

    /// <summary>How long after a payment the notice shows it. A node keeps a waiting transaction for three days, and one from
    /// a block that was replaced for a week, so an older one no longer pays anybody beside a second payment. Its History row
    /// stays.</summary>
    internal static readonly TimeSpan UnseenNoticeFor = TimeSpan.FromDays(7);

    [RelayCommand]
    private void CloseUnseenNotice()
    {
        _unseenClosed.UnionWith(_unseen);
        UnseenNotice = string.Empty;
    }

    private void ForgetUnseenPayments()
    {
        _unseen = new(StringComparer.Ordinal);
        _seenElsewhere = (0, []);
        UnseenNotice = string.Empty;
    }

    /// <summary>Returns the recorded payments a wallet that has scanned must list, or null while one is being broadcast,
    /// which is recorded before the node has it. A record without a date (from Xrypt 1.1.1 or earlier) and one older than a
    /// raised restore height are left out: those may lie in blocks this scan skipped. So is every record of a watch-only
    /// wallet, which does not see what it spends.</summary>
    private List<string>? RecordedPayments() => Relaying ? null
        : !CanSpend ? []
        : _secrets.Payments.Where(p => p.Value.Time is { } time && IsScanned(time, _secrets, DaemonHeight, NowForCheck())).Select(p => p.Key).ToList();

    /// <summary>Returns whether the blocks a payment made at <paramref name="time"/> can be in lie above the restore height,
    /// counted back from the <paramref name="tip"/> with a day to spare. A restore height that was never raised lies below
    /// every payment made here.</summary>
    internal static bool IsScanned(long time, WalletCredentials wallet, ulong tip, DateTimeOffset now)
    {
        if (wallet.LowestRestoreHeight == wallet.RestoreHeight)
        {
            return true;
        }

        ulong blocksAgo = (ulong)Math.Max(0, now.ToUnixTimeSeconds() - time) / 120;
        return tip > blocksAgo && tip - blocksAgo >= wallet.RestoreHeight + RestoreHeights.SafetyMargin;
    }

    /// <summary>Notes which of the <paramref name="recorded"/> payments no account lists. <paramref name="entries"/> is the
    /// history of the account on screen. The other accounts are asked only for what it does not hold, which also asks a
    /// second time for a payment the node has just passed on: wallet-rpc lists what it finds in the node from the next call
    /// on.</summary>
    private async Task FindUnseenPaymentsAsync(List<string> recorded, IReadOnlyList<TransferEntry> entries, CancellationToken ct)
    {
        var missing = recorded.ToHashSet(StringComparer.Ordinal);
        missing.ExceptWith(ListedIn(entries));
        if (missing.Count > 0 && (_seenElsewhere.Height != Height || !missing.IsSubsetOf(_seenElsewhere.TxIds)))
        {
            IReadOnlyList<TransferEntry> all = await (WholeHistoryForCheck?.Invoke(ct) ?? _wallet.GetWholeHistoryAsync(ct));
            _seenElsewhere = (Height, ListedIn(all).ToHashSet(StringComparer.Ordinal));
        }

        if (missing.Count > 0)
        {
            missing.ExceptWith(_seenElsewhere.TxIds);
        }

        if (!missing.SetEquals(_unseen))
        {
            _unseen = missing;
            ShowUnseenNotice();
        }
    }

    /// <summary>Returns the transactions (lower-case ids) of a history, without those wallet-rpc calls failed (see <see
    /// cref="HistoryRow.Failed"/>): it counts their coins as unspent again, though the payment may still arrive.</summary>
    private static IEnumerable<string> ListedIn(IEnumerable<TransferEntry> entries) =>
        entries.Where(e => e.Type != HistoryRow.Failed).Select(e => e.TxId.ToLowerInvariant());

    /// <summary>Adds a row for each recorded payment of this account that the node does not list. It takes the place of one
    /// that wallet-rpc calls failed.</summary>
    private IReadOnlyList<TransferEntry> WithUnseenPayments(IReadOnlyList<TransferEntry> entries)
    {
        var listed = ListedIn(entries).ToHashSet(StringComparer.Ordinal);
        List<TransferEntry> rows = _unseen.Where(id => !listed.Contains(id) && _secrets.Payments.ContainsKey(id))
            .Select(id => (Id: id, Paid: _secrets.Payments[id]))
            .Where(p => (p.Paid.Account ?? 0) == AccountIndex)
            .Select(p => new TransferEntry
            {
                TxId = p.Id,
                Type = HistoryRow.Unseen,
                Amount = AmountSent(p.Paid, AccountIndex) ?? 0,
                Fee = entries.FirstOrDefault(e => string.Equals(e.TxId, p.Id, StringComparison.OrdinalIgnoreCase))?.Fee ?? 0, // the record has none
                Timestamp = (ulong)(p.Paid.Time ?? 0),
                SubaddrIndex = new SubaddressIndex { Major = AccountIndex },
            }).ToList();
        return rows.Count == 0 ? entries
            : entries.Where(e => e.Type != HistoryRow.Failed || !rows.Exists(r => string.Equals(r.TxId, e.TxId, StringComparison.OrdinalIgnoreCase)))
                .Concat(rows).OrderByDescending(e => e.Timestamp).ToList();
    }

    /// <summary>Says on the Send tab which payments the node does not list, because paying one again can pay twice. A payment
    /// whose broadcast was cut off has its own warning there.</summary>
    private void ShowUnseenNotice()
    {
        long since = NowForCheck().Subtract(UnseenNoticeFor).ToUnixTimeSeconds();
        List<string> told = _unseen.Where(id => !_unseenClosed.Contains(id) && _secrets.Payments.TryGetValue(id, out SentPayment? p)
                                                && !p.NeedsCheck && p.Time >= since).ToList();
        string Named(string id)
        {
            SentPayment p = _secrets.Payments[id];
            string to = string.Join(", ", p.Destinations.Select(d => $"{(HideBalances ? Masked : XmrAmount.Format(d.Amount) + " XMR")} to {Who(d.Address)}"));
            return $"{to} on {DateTimeOffset.FromUnixTimeSeconds(p.Time ?? 0).ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}, txid {id}";
        }

        UnseenNotice = told.Count == 0 ? string.Empty
            : (told.Count == 1 ? "A payment you sent is not seen at this node: " : $"{told.Count} payments you sent are not seen at this node: ")
              + string.Join("; ", told.Take(3).Select(Named)) + (told.Count > 3 ? "; the others are in History" : string.Empty)
              + (told.Count == 1
                  ? ". It may still arrive, and then a second payment pays twice. Look up the txid in a block explorer before you pay again."
                  : ". They may still arrive, and then a second payment pays twice. Look up the txids in a block explorer before you pay again.");
    }

    /// <summary>Gets the recipient of each sent payment from the vault record where wallet-rpc no longer has
    /// it (a wallet restored from its seed after a lock keeps no recipients).</summary>
    private IReadOnlyList<TransferEntry> WithKeptDestinations(IReadOnlyList<TransferEntry> entries)
    {
        foreach (TransferEntry e in entries)
        {
            if (e.Type is not ("in" or "pool" or "block") && e.Destinations is not { Count: > 0 }
                && _secrets.Payments.TryGetValue(e.TxId.ToLowerInvariant(), out SentPayment? kept) && kept.Destinations.Count > 0)
            {
                e.Destinations = kept.Destinations.Select(d => new TransferDestination { Address = d.Address, Amount = d.Amount }).ToList();
            }
        }

        return entries;
    }

    /// <summary>Returns the identity of a row across rebuilds: its transaction, its direction and its subaddress (one
    /// transaction can pay several addresses of this wallet, one row each). Height, time and type are excluded,
    /// because they change while a pending transfer is mined.</summary>
    private static (string TxId, bool Incoming, uint Major, uint Minor) RowIdentity(TransferEntry t) =>
        (t.TxId, t.Type is "in" or "pool" or "block", t.SubaddrIndex.Major, t.SubaddrIndex.Minor);

    private void RebuildHistoryRows()
    {
        // The expanded row stays expanded, together with a note being typed in it, while rows rebuild as blocks
        // arrive. Only that row qualifies; rows with the same identity are told apart by their position among
        // them.
        HistoryRow? open = History.FirstOrDefault(r => r.IsExpanded);
        (string, bool, uint, uint)? openId = open is null ? null : RowIdentity(open.Entry);
        int openPlace = open is null ? -1 : History.TakeWhile(r => !ReferenceEquals(r, open)).Count(r => RowIdentity(r.Entry) == openId);
        int place = 0;
        var rows = new List<HistoryRow>(); // built first, so a row that fails leaves the list as it was
        string query = HistorySearch.Trim();
        Dictionary<TransferEntry, decimal> balances = RunningBalances(_entries);
        foreach (TransferEntry t in _entries)
        {
            HistoryRow row = BuildRow(t, balances.TryGetValue(t, out decimal after) ? after : null);
            bool shown = HistoryFilter switch
            {
                1 => row.IsIncoming,
                2 => row.IsOutgoing,
                3 => row.IsPending || row.IsUnseen,
                _ => true,
            };
            if (shown && row.Matches(query))
            {
                if (open is not null && RowIdentity(t) == openId && place++ == openPlace)
                {
                    row.IsExpanded = true;
                    row.NoteDraft = open.NoteDraft;
                }

                rows.Add(row);
            }
        }

        History.Clear();
        foreach (HistoryRow row in rows)
        {
            History.Add(row);
        }

        HasHistory = _entries.Count > 0;
        NoHistoryMatches = HasHistory && History.Count == 0;
    }

    private HistoryRow BuildRow(TransferEntry t, decimal? balanceAfter)
    {
        string note = _secrets.TxNotes.GetValueOrDefault(t.TxId) ?? string.Empty;
        string receivedAt = string.Empty;
        IReadOnlyList<string>? destinations = null;
        var labels = new List<string>();
        if (t.Type is "in" or "pool" or "block")
        {
            uint a = t.SubaddrIndex.Major;
            uint i = t.SubaddrIndex.Minor;
            string label = LabelOf(a, i);
            string name = label.Length > 0 ? label : (a, i) switch
            {
                (0, 0) => "the main address",
                (_, 0) => "the account address",
                _ => $"subaddress #{i}",
            };
            string account = HasSeveralAccounts ? $" of {Accounts.FirstOrDefault(c => c.Index == a)?.Name ?? $"account #{a}"}" : string.Empty;
            receivedAt = $"Arrived at {name}{account}";
            labels.Add(label.Length > 0 ? label : (a, i) switch
            {
                (0, 0) => "Main address",
                (_, 0) => "Account address",
                _ => $"Subaddress #{i}",
            });
        }
        else if (t.Destinations is { Count: > 0 } dests)
        {
            destinations = dests.Select(d => $"{Who(d.Address)} · {(HideBalances ? Masked : XmrAmount.Format(d.Amount) + " XMR")}").ToList();
            labels.AddRange(dests.Select(d => Who(d.Address)).Distinct());
        }

        // A payment can be listed before the scan has found the coins it spent, and no balance is below zero.
        string balance = HideBalances ? Masked : balanceAfter is { } after ? XmrAmount.Format(Math.Max(0m, after)) : string.Empty;
        return new HistoryRow(t, Height, HideBalances, note, receivedAt, destinations, labels, balance);
    }

    /// <summary>Computes the account balance after each transfer, starting from the oldest: incoming amounts minus
    /// outgoing amounts and their fees (one the node does not list moves nothing).
    /// Transfers waiting for a block come last. A transfer whose amount is not known has no entry, and neither has any
    /// after it.</summary>
    internal static Dictionary<TransferEntry, decimal> RunningBalances(IReadOnlyList<TransferEntry> entries)
    {
        var after = new Dictionary<TransferEntry, decimal>(ReferenceEqualityComparer.Instance);
        decimal balance = 0m;
        foreach (TransferEntry t in entries.OrderBy(e => e.Height == 0 ? ulong.MaxValue : e.Height).ThenBy(e => e.Timestamp))
        {
            if (!HistoryRow.IsKnown(t.Amount))
            {
                break;
            }

            balance += t.Type switch
            {
                "in" or "pool" or "block" => MoneroRpcClient.AtomicToXmr(t.Amount),
                HistoryRow.Failed or HistoryRow.Unseen => 0m,
                _ => -(MoneroRpcClient.AtomicToXmr(t.Amount) + MoneroRpcClient.AtomicToXmr(t.Fee)),
            };
            after[t] = balance;
        }

        return after;
    }

    internal static bool SameHistory(IReadOnlyList<TransferEntry> shown, IReadOnlyList<TransferEntry> fresh)
    {
        if (shown.Count != fresh.Count)
        {
            return false;
        }

        for (int i = 0; i < fresh.Count; i++)
        {
            TransferEntry a = shown[i], b = fresh[i];
            if (a.TxId != b.TxId || a.Type != b.Type || a.Height != b.Height || a.Amount != b.Amount || a.Timestamp != b.Timestamp
                || a.Locked != b.Locked || a.DoubleSpendSeen != b.DoubleSpendSeen)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Expands or collapses the details of a row.</summary>
    [RelayCommand]
    private void ToggleRow(HistoryRow? row)
    {
        if (row is null)
        {
            return;
        }

        bool open = !row.IsExpanded;
        foreach (HistoryRow other in History)
        {
            other.IsExpanded = false;
        }

        row.IsExpanded = open;
        row.NoteDraft = row.Note;
    }

    /// <summary>Saves the note of a transaction in the vault (the wallet file is shredded at every
    /// lock).</summary>
    [RelayCommand]
    private async Task SaveNoteAsync(HistoryRow? row)
    {
        if (row is null)
        {
            return;
        }

        HistoryNotice = string.Empty; // cleared first, so a closed notice shows again when the same text returns
        string note = row.NoteDraft.Trim();
        if (note.Length > 500)
        {
            HistoryNotice = "Notes are limited to 500 characters.";
            return;
        }

        string? before = _secrets.TxNotes.GetValueOrDefault(row.TxId);
        if (note.Length == 0)
        {
            _secrets.TxNotes.Remove(row.TxId);
        }
        else
        {
            _secrets.TxNotes[row.TxId] = note;
        }

        if (await SaveProfileAsync() is { } error)
        {
            if (before is null)
            {
                _secrets.TxNotes.Remove(row.TxId);
            }
            else
            {
                _secrets.TxNotes[row.TxId] = before;
            }

            HistoryNotice = error;
            return;
        }

        HistoryNotice = string.Empty;
        row.Note = note;
        Toast(note.Length == 0 ? "The note is removed." : "The note is saved.");
    }

    [RelayCommand]
    private void CopyRowTxId(HistoryRow? row)
    {
        if (row is not null)
        {
            Copy(row.TxId, "Transaction ID");
        }
    }

    /// <summary>Opens Tools with an outgoing payment from History filled in, to prove it.</summary>
    [RelayCommand]
    private async Task ProveRowAsync(HistoryRow? row)
    {
        if (row is null || !row.IsOutgoing)
        {
            return;
        }

        VerifyTxId = row.TxId;
        VerifyAddress = row.Entry.Destinations is { Count: 1 } d ? d[0].Address : string.Empty;
        VerifyResult = string.Empty;
        ToolsSection = 0; // the payment proof, whichever tool was open
        SelectedTab = 4;
        await FetchTxKeyAsync();
    }

    /// <summary>Raised when the export sheet is confirmed; the view shows the save dialog and writes <see
    /// cref="BuildHistoryCsv"/> with the choices made.</summary>
    public event Action<HistoryCsvOptions>? ExportHistoryRequested;

    /// <summary>Gets the sheet that asks which rows and columns to export while it is open, or null.</summary>
    [ObservableProperty] private HistoryExportSheetViewModel? _exportSheet;

    /// <summary>Gets the place of the question about a synced folder for the exported file.</summary>
    public SyncPrompt HistorySync { get; } = new();

    /// <summary>Opens the export sheet: which rows, which columns, and what the file will be.</summary>
    [RelayCommand]
    private void ExportHistory()
    {
        var sheet = new HistoryExportSheetViewModel(_entries.Count, History.Count);
        sheet.Confirmed += options =>
        {
            ExportSheet = null;
            ExportHistoryRequested?.Invoke(options);
        };
        sheet.Closed += () =>
        {
            if (ReferenceEquals(ExportSheet, sheet))
            {
                ExportSheet = null;
            }
        };
        ExportSheet = sheet;
    }

    /// <summary>Returns the history as CSV for spreadsheets: the rows and columns <paramref name="options"/> choose, the
    /// whole account with transaction IDs and without notes when none are given.</summary>
    public string BuildHistoryCsv(HistoryCsvOptions? options = null)
    {
        HistoryCsvOptions o = options ?? HistoryCsvOptions.Default;
        var sb = new StringBuilder();
        sb.Append("date,type,amount_xmr,fee_xmr,height");
        if (o.TransactionIds)
        {
            sb.Append(",txid");
        }

        if (o.Notes)
        {
            sb.Append(",note");
        }

        sb.AppendLine();
        IEnumerable<TransferEntry> rows = o.OnlyShown ? History.Select(r => r.Entry) : _entries;
        foreach (TransferEntry t in rows)
        {
            // Transaction ID, type and date never contain commas or quotes (hex, fixed words, fixed
            // format); a note may.
            sb.Append(t.Date).Append(',')
              .Append(t.Type == HistoryRow.Failed ? HistoryRow.Unseen : t.Type).Append(',') // as on the screen
              .Append(HistoryRow.IsKnown(t.Amount) ? MoneroRpcClient.AtomicToXmr(t.Amount).ToString("0.############", CultureInfo.InvariantCulture) : string.Empty).Append(',')
              .Append(MoneroRpcClient.AtomicToXmr(t.Fee).ToString("0.############", CultureInfo.InvariantCulture)).Append(',')
              .Append(t.Height);
            if (o.TransactionIds)
            {
                sb.Append(',').Append(t.TxId);
            }

            if (o.Notes)
            {
                sb.Append(',').Append(CsvField(_secrets.TxNotes.GetValueOrDefault(t.TxId) ?? string.Empty));
            }

            sb.AppendLine();
        }

        return sb.ToString();
    }

    /// <summary>Quotes a field per RFC 4180 and puts an apostrophe before anything a spreadsheet would
    /// evaluate as a formula (=, +, -, @), because a note is user text and must never become a
    /// formula. A spreadsheet set to another separator splits the note itself at a semicolon, a tab or a
    /// line break, and the quotes do not stop that, so the start of each such part counts too, also behind
    /// spaces and quotes.</summary>
    internal static string CsvField(string value)
    {
        string v = FormulaStart().Replace(value is ['\t' or '\r', ..] ? "'" + value : value, "$1$2'");
        return v.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + v.Replace("\"", "\"\"") + "\"" : v;
    }

    [System.Text.RegularExpressions.GeneratedRegex("(^|[;\\t\\r\\n])([ \"]*)(?=[=+@-])", System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex FormulaStart();
}
