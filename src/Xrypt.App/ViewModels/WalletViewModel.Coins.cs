using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>One unspent output (a coin) on the Coins tab.</summary>
public sealed partial class CoinRow : ObservableObject
{
    public CoinRow(OwnedOutput output, string amountText, string receivedAt, string age, bool canFreeze)
    {
        Output = output;
        AmountText = amountText;
        _receivedAt = receivedAt;
        _age = age;
        CanFreeze = canFreeze;
        _isFrozen = output.Frozen;
    }

    public OwnedOutput Output { get; }

    public string KeyImage => Output.KeyImage;

    public string TxId => Output.TxHash;

    /// <summary>Gets a short form such as "3fa9c1…e77d", enough to tell coins apart.</summary>
    public string ShortTxId => TxId.Length > 16 ? TxId[..8] + "…" + TxId[^6..] : TxId;

    public string AmountText { get; }

    /// <summary>Gets a hint such as "Arrived at Alice" (the subaddress label), which tells who knows
    /// about the coin.</summary>
    [ObservableProperty] private string _receivedAt;

    /// <summary>Gets the confirmations of the coin ("12 confirmations").</summary>
    [ObservableProperty] private string _age;

    public bool IsLocked => !Output.Unlocked;

    /// <summary>Gets whether the coin can be frozen: the wallet can spend and its key image is
    /// known.</summary>
    public bool CanFreeze { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FreezeLabel))]
    private bool _isFrozen;

    public string FreezeLabel => IsFrozen ? "Unfreeze" : "Freeze";
}

public sealed partial class WalletViewModel
{
    /// <summary>Gets the unspent outputs of the selected account that pass the filter, in the chosen order (largest
    /// first unless sorted by age).</summary>
    public ObservableCollection<CoinRow> Coins { get; } = new();

    /// <summary>Every coin of the account regardless of the filter, as counted by the summary and the send
    /// summary.</summary>
    private readonly List<CoinRow> _coinRows = new();

    private IReadOnlyList<OwnedOutput> _outputs = Array.Empty<OwnedOutput>();

    /// <summary>Gets whether the account has any coins (the empty state covers the case where it
    /// has none).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NoCoinsMatch))]
    private bool _hasCoins;

    /// <summary>Gets or sets which coins are listed: 0 all, 1 spendable (neither frozen nor maturing), 2 frozen,
    /// 3 maturing.</summary>
    [ObservableProperty] private int _coinFilter;

    /// <summary>Gets or sets the order: 0 largest first, 1 oldest first (a coin still in the pool, being the newest,
    /// comes last).</summary>
    [ObservableProperty] private int _coinSort;

    partial void OnCoinFilterChanged(int value) => ShowCoins();

    partial void OnCoinSortChanged(int value) => ShowCoins();

    /// <summary>Gets whether coins exist but the filter hides all of them.</summary>
    public bool NoCoinsMatch => HasCoins && Coins.Count == 0;

    [ObservableProperty] private string _coinsSummary = string.Empty;

    [ObservableProperty] private string _coinsNotice = string.Empty;

    /// <summary>Gets the total of the frozen coins in atomic units, shown below the balance ("2.5 XMR frozen"). The
    /// balance stays as wallet-rpc reports it, which excludes frozen coins.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasFrozen))]
    [NotifyPropertyChangedFor(nameof(FrozenDisplay))]
    private ulong _frozenAtomic;

    public bool HasFrozen => FrozenAtomic > 0;

    public string FrozenDisplay => HideBalances ? $"{Masked} XMR frozen" : $"{XmrAmount.Format(FrozenAtomic)} XMR frozen";

    /// <summary>Gets how many frozen coins of this wallet the running backend has frozen (all of
    /// them once the scan has found them).</summary>
    public int FrozenCount => _secrets.FrozenKeyImages.Count;

    /// <summary>Explains, when a send fails for lack of funds while coins are frozen, that those
    /// coins were left out on purpose, so the balance and the refusal do not seem to contradict each
    /// other.</summary>
    private string FrozenHint(Exception ex) =>
        HasFrozen && ex is MoneroRpcClient.MoneroRpcException rpc && rpc.Message.Contains("money", StringComparison.OrdinalIgnoreCase)
            ? " Frozen coins (Coins tab) are never spent: unfreeze one to spend it."
            : string.Empty;

    /// <summary>Returns " · 2 frozen coins not included" for the send summary, or an empty
    /// string.</summary>
    private string FrozenNote()
    {
        int n = _outputs.Count(o => o.Frozen);
        return n == 0 ? string.Empty : n == 1 ? " · 1 frozen coin not included" : $" · {n} frozen coins not included";
    }

    /// <summary>Freezes again what the vault lists as frozen, then lists the coins. A coin the backend holds frozen
    /// but the vault does not list is thawed, because files kept at an earlier lock froze it and it was unfrozen
    /// since.</summary>
    private async Task RefreshCoinsAsync(CancellationToken ct)
    {
        if (CanSpend && _secrets.FrozenKeyImages.Count > 0)
        {
            await _wallet.ApplyFrozenAsync(_secrets.FrozenKeyImages, ct);
        }

        uint account = AccountIndex;
        IReadOnlyList<OwnedOutput> outputs = await _wallet.GetCoinsAsync(account, ct);
        if (ThawsUnlistedCoins)
        {
            await _wallet.ThawUnlistedAsync(outputs, _secrets.FrozenKeyImages, ct);
        }
        else if (IsSecureWallet)
        {
            NoteBackendFreezes(_secrets.FrozenKeyImages, outputs); // its kept files carry its freezes, not the vault
        }

        if (account == AccountIndex && !SameCoins(_outputs, outputs))
        {
            SetCoins(outputs);
        }
    }

    /// <summary>Freezes every frozen coin again before a payment is built, and returns why the payment must
    /// wait when that fails, or null when it may proceed. A coin the scan has not found is unknown to
    /// wallet-rpc, so its freeze fails, and it would become an ordinary coin once the scan reached it between
    /// the freeze and the build.</summary>
    private async Task<string?> ApplyFrozenForSendAsync(CancellationToken ct)
    {
        if (!CanSpend || _secrets.FrozenKeyImages.Count == 0)
        {
            return null;
        }

        int frozen = await _wallet.ApplyFrozenAsync(_secrets.FrozenKeyImages, ct);
        if (frozen < _secrets.FrozenKeyImages.Count && IsSynced)
        {
            // A synced wallet goes ahead on the view that a coin still not frozen is one the scan never found. A
            // freeze can also fail for another reason (an HTTP error) on a coin the backend holds, so the coins are
            // read once more, and one that is listed, present and not frozen stops the payment (S2-05).
            IReadOnlyList<OwnedOutput> coins = await _wallet.GetCoinsAsync(AccountIndex, ct);
            if (ListedCoinLeftUnfrozen(_secrets.FrozenKeyImages, coins))
            {
                return "A coin you froze could not be kept out of this payment just now. Try again in a moment.";
            }
        }

        return FrozenSendBlock(_secrets.FrozenKeyImages.Count, frozen, IsSynced);
    }

    /// <summary>Returns whether a payment that spends <paramref name="spentKeyImages"/> (as wallet-rpc reported them)
    /// spends a coin the vault lists as frozen. A coin frozen while the payment was being built can be among its inputs,
    /// so a payment is checked once more when it is built, before it is shown for review.</summary>
    internal static bool SpendsListedCoin(IEnumerable<string> listed, IReadOnlyList<string> spentKeyImages)
    {
        var names = new HashSet<string>(listed, StringComparer.OrdinalIgnoreCase);
        return spentKeyImages.Any(names.Contains);
    }

    private const string FrozenWhileBuilding =
        "A coin was frozen while this payment was being built, and the payment would have spent it. Nothing was sent. Try again.";

    /// <summary>Returns whether <paramref name="coins"/> holds a coin that <paramref name="listed"/> (the vault's frozen
    /// list) names but the backend does not hold frozen.</summary>
    internal static bool ListedCoinLeftUnfrozen(IEnumerable<string> listed, IEnumerable<OwnedOutput> coins)
    {
        var names = new HashSet<string>(listed, StringComparer.Ordinal);
        return coins.Any(c => !c.Frozen && c.KeyImage.Length > 0 && names.Contains(c.KeyImage));
    }

    /// <summary>Returns the wait message shown when some of the <paramref name="listed"/> frozen coins are not frozen
    /// in the backend (<paramref name="frozen"/> are) and the scan is behind, so they cannot be kept out of a payment
    /// yet. Once the scan has caught up, a coin still not found is not in this wallet and cannot be spent
    /// either.</summary>
    internal static string? FrozenSendBlock(int listed, int frozen, bool synced) =>
        frozen >= listed || synced
            ? null
            : "The wallet scan has not found some of the coins you froze yet, so they cannot be kept out of this payment. " +
              "Wait for the wallet to finish syncing, then try again.";

    /// <summary>Freezes what the vault lists as frozen and builds the payment (<paramref name="build"/>) with nothing
    /// else querying the wallet in between. No refresh of this view takes the gate, and while a coin is frozen the
    /// timed refresh of the backend is paused, so the scan cannot find a coin after the freeze and before the inputs
    /// are chosen. When a listed coin cannot be frozen yet, the wait text is set and nothing is built. With no frozen
    /// coin there is nothing to keep apart, so the payment is built at once without waiting for a refresh (the gate is
    /// held only by a refresh of the account on screen, never by reads of other accounts), unless <paramref
    /// name="chosenCoins"/> is set, because a payment from picked coins keeps the others apart in the same
    /// way.</summary>
    internal async Task<(string? Wait, T? Built)> BuildWithFrozenCoinsAsync<T>(Func<Task<T>> build, CancellationToken ct, bool chosenCoins = false)
    {
        if (!CanSpend || (_secrets.FrozenKeyImages.Count == 0 && !chosenCoins))
        {
            return (null, await build());
        }

        try
        {
            await _refreshGate.WaitAsync(ct);
        }
        catch (ObjectDisposedException)
        {
            throw new OperationCanceledException(ct); // locked while waiting
        }

        try
        {
            return await _wallet.WithRefreshPausedAsync(async () =>
            {
                if (await ApplyFrozenForSendAsync(ct) is { } wait)
                {
                    return ((string?)wait, default(T));
                }

                return ((string?)null, await build());
            }, ct);
        }
        finally
        {
            try { _refreshGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>Gets the gate a refresh holds while reading (for the checks, to simulate a refresh in
    /// progress).</summary>
    internal SemaphoreSlim RefreshGateForCheck => _refreshGate;

    /// <summary>Marks a coin as frozen in the vault record of this wallet (UI previews and tests
    /// only; no backend and nothing saved).</summary>
    internal void FreezeForPreview(string keyImage)
    {
        if (!_secrets.FrozenKeyImages.Contains(keyImage))
        {
            _secrets.FrozenKeyImages.Add(keyImage);
        }
    }

    /// <summary>Replaces the coin list (also used by the UI previews).</summary>
    internal void SetCoins(IReadOnlyList<OwnedOutput> outputs)
    {
        _outputs = outputs;
        OnPropertyChanged(nameof(BalanceLabel));
        RebuildCoinRows();
    }

    private void RebuildCoinRows()
    {
        _coinRows.Clear();
        ulong frozen = 0, total = 0;
        foreach (OwnedOutput o in _outputs)
        {
            // The vault decides what is frozen; the wallet-rpc flag lags until applied again.
            o.Frozen = o.Frozen || (o.KeyImage.Length > 0 && _secrets.FrozenKeyImages.Contains(o.KeyImage));
            total += o.Amount;
            if (o.Frozen)
            {
                frozen += o.Amount;
            }

            _coinRows.Add(new CoinRow(o,
                HideBalances ? Masked : XmrAmount.Format(o.Amount) + " XMR",
                CoinReceivedAt(o),
                CoinAge(o),
                CanSpend && o.KeyImage.Length > 0));
        }

        FrozenAtomic = frozen;
        HasCoins = _coinRows.Count > 0;
        int frozenCount = _coinRows.Count(c => c.IsFrozen);
        string amounts = HideBalances ? string.Empty
            : $" \u00B7 {XmrAmount.Format(total)} XMR" + (frozen > 0 ? $", {XmrAmount.Format(frozen)} of which is frozen" : string.Empty);
        CoinsSummary = _coinRows.Count == 0 ? string.Empty
            : $"{_coinRows.Count} {(_coinRows.Count == 1 ? "coin" : "coins")}" + (frozenCount > 0 ? $" \u00B7 {frozenCount} frozen" : string.Empty) + amounts;
        ShowCoins();
        RebuildCoinChoices(); // the Pick coins list on the Send tab follows the same coins
    }

    /// <summary>Updates what the coin rows and the Pick coins list say about confirmations and address names, in place, so
    /// both lists keep their scroll position and their ticks.</summary>
    private void UpdateCoinTexts()
    {
        foreach (CoinRow row in _coinRows)
        {
            row.ReceivedAt = CoinReceivedAt(row.Output);
            if (Height > row.Output.BlockHeight) // a wallet that scans again has not reached the others yet
            {
                row.Age = CoinAge(row.Output);
            }
        }

        foreach (CoinChoice choice in CoinChoices)
        {
            choice.TextsChanged();
        }
    }

    /// <summary>Lists the coins that pass the filter, in the chosen order.</summary>
    private void ShowCoins()
    {
        IEnumerable<CoinRow> shown = _coinRows.Where(c => CoinFilter switch
        {
            1 => !c.IsFrozen && !c.IsLocked,
            2 => c.IsFrozen,
            3 => c.IsLocked,
            _ => true,
        });
        shown = CoinSort == 1
            ? shown.OrderBy(c => c.Output.BlockHeight == 0 ? ulong.MaxValue : c.Output.BlockHeight).ThenByDescending(c => c.Output.Amount)
            : shown.OrderByDescending(c => c.Output.Amount).ThenBy(c => c.Output.BlockHeight);
        Coins.Clear();
        foreach (CoinRow row in shown)
        {
            Coins.Add(row);
        }

        OnPropertyChanged(nameof(NoCoinsMatch));
    }

    private string CoinReceivedAt(OwnedOutput o)
    {
        uint a = o.SubaddrIndex.Major;
        uint i = o.SubaddrIndex.Minor;
        string label = LabelOf(a, i);
        return label.Length > 0 ? $"Arrived at {label}" : (a, i) switch
        {
            (0, 0) => "Arrived at the main address",
            (_, 0) => "Arrived at the account address",
            _ => $"Arrived at subaddress #{i.ToString(CultureInfo.InvariantCulture)}",
        };
    }

    private string CoinAge(OwnedOutput o)
    {
        if (o.BlockHeight == 0 || Height <= o.BlockHeight)
        {
            return "in the pool";
        }

        ulong confirmations = Height - o.BlockHeight;
        string conf = confirmations.ToString("N0", CultureInfo.InvariantCulture) + (confirmations == 1 ? " confirmation" : " confirmations");
        return conf; // maturing has a badge of its own
    }

    private static bool SameCoins(IReadOnlyList<OwnedOutput> shown, IReadOnlyList<OwnedOutput> fresh) =>
        shown.Count == fresh.Count && shown.Zip(fresh).All(p =>
            p.First.KeyImage == p.Second.KeyImage && p.First.TxHash == p.Second.TxHash && p.First.Amount == p.Second.Amount
            && p.First.Frozen == p.Second.Frozen && p.First.Unlocked == p.Second.Unlocked && p.First.BlockHeight == p.Second.BlockHeight);

    /// <summary>Freezes or unfreezes a coin, at once in the running backend and in the vault so it
    /// persists across a lock. Either both succeed or neither does.</summary>
    [RelayCommand]
    private async Task ToggleFreezeAsync(CoinRow? row)
    {
        if (row is null || !row.CanFreeze)
        {
            return;
        }

        if (Sending || ShowSendConfirm || Relaying)
        {
            // A payment under way was built with the coins as they were, so a freeze now would not keep a coin out of it.
            CoinsNotice = "Coins cannot be frozen or unfrozen while a payment is being prepared, reviewed or sent.";
            return;
        }

        if (!IsReady)
        {
            return;
        }

        bool freeze = !row.IsFrozen;
        string keyImage = row.KeyImage;
        CoinsNotice = string.Empty;
        try
        {
            await _wallet.SetFrozenAsync(keyImage, freeze, _cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            CoinsNotice = (freeze ? "That coin could not be frozen: " : "That coin could not be unfrozen: ") + Friendly(ex);
            return;
        }

        bool wasListed = _secrets.FrozenKeyImages.Contains(keyImage);
        if (freeze && !wasListed)
        {
            _secrets.FrozenKeyImages.Add(keyImage);
        }
        else if (!freeze)
        {
            _secrets.FrozenKeyImages.Remove(keyImage);
        }

        if (await SaveProfileAsync() is { } error)
        {
            // Restores both, because a coin frozen here but not in the vault would thaw at the next
            // lock.
            if (freeze && !wasListed)
            {
                _secrets.FrozenKeyImages.Remove(keyImage);
            }
            else if (!freeze && wasListed)
            {
                _secrets.FrozenKeyImages.Add(keyImage);
            }

            try { await _wallet.SetFrozenAsync(keyImage, !freeze, _cts.Token); } catch (Exception ex) { Log.WarnOnce("coin-revert", "A coin state could not be restored: " + ex.GetType().Name); }
            CoinsNotice = error;
            return;
        }

        row.IsFrozen = freeze;
        row.Output.Frozen = freeze;
        RebuildCoinRows();
        OnPropertyChanged(nameof(FrozenCount));
        Toast(freeze ? "The coin is frozen and stays unspent until you unfreeze it." : "The coin is unfrozen.");
        _ = SoftRefreshAsync(); // the spendable balance changes with it
    }

    [RelayCommand]
    private void CopyCoinTxId(CoinRow? row)
    {
        if (row is not null)
        {
            Copy(row.TxId, "Transaction ID");
        }
    }
}
