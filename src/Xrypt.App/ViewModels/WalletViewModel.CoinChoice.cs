using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.App.ViewModels;

/// <summary>One coin in the Pick coins list of the Send tab; when ticked, the payment may spend
/// it.</summary>
public sealed partial class CoinChoice : ObservableObject
{
    private readonly Action<CoinChoice> _changed;

    internal CoinChoice(CoinRow row, bool canChoose, bool chosen, Action<CoinChoice> changed)
    {
        Row = row;
        CanChoose = canChoose;
        _isChosen = canChoose && chosen;
        _changed = changed;
    }

    public CoinRow Row { get; }

    public string KeyImage => Row.KeyImage;

    public string ReceivedAt => Row.ReceivedAt;

    public string AmountText => Row.AmountText;

    public string Age => Row.Age;

    public bool IsFrozen => Row.IsFrozen;

    public bool IsLocked => Row.IsLocked;

    /// <summary>Gets whether the coin is spendable now: not frozen, past its 10 confirmations, and with a key image
    /// found by the scan.</summary>
    public bool CanChoose { get; }

    [ObservableProperty] private bool _isChosen;

    partial void OnIsChosenChanged(bool value)
    {
        if (value && !CanChoose)
        {
            IsChosen = false; // a coin that cannot be spent now is never shown ticked, whatever set it
            return;
        }

        _changed(this);
    }

    /// <summary>Gets the screen reader text for the tick box: where the coin arrived, its amount, and why it cannot be
    /// picked.</summary>
    public string AccessibleName => $"{ReceivedAt}, {AmountText}" + (IsFrozen ? ", frozen" : IsLocked ? ", maturing" : string.Empty);

    /// <summary>Tells the view that the texts of the row changed.</summary>
    internal void TextsChanged()
    {
        OnPropertyChanged(nameof(ReceivedAt));
        OnPropertyChanged(nameof(Age));
        OnPropertyChanged(nameof(AccessibleName));
    }
}

/// <summary>One of your own addresses at which the coins of a payment arrived, with their
/// count.</summary>
public sealed record CoinSource(string Name, int Count)
{
    public string CountText => Count == 1 ? "1 coin" : Count.ToString(CultureInfo.InvariantCulture) + " coins";
}

public sealed partial class WalletViewModel
{
    // ------------------------------------------------------------------ coin picking (Send)

    /// <summary>Gets or sets whether the Pick coins list is open, in which case the payment uses only the ticked coins.
    /// When it is closed the wallet picks as usual and nothing stays ticked.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ChooseCoinsLabel))]
    private bool _choosingCoins;

    public string ChooseCoinsLabel => ChoosingCoins ? "Let the wallet pick" : "Pick coins";

    /// <summary>Gets the coins of the account, largest first, for the Pick coins list.</summary>
    public ObservableCollection<CoinChoice> CoinChoices { get; } = new();

    public bool HasCoinChoices => CoinChoices.Count > 0;

    /// <summary>Gets whether the ticks can change; they are fixed while a payment is built from them or reviewed,
    /// because the review describes what was built.</summary>
    public bool CoinChoicesEditable => !Sending && !ShowSendConfirm;

    /// <summary>The ticked key images. Only coins spendable now remain in it (see <see
    /// cref="RebuildCoinChoices"/>).</summary>
    private readonly HashSet<string> _chosenCoins = new(StringComparer.Ordinal);

    [ObservableProperty] private string _chosenCoinsSummary = string.Empty;

    [RelayCommand]
    private void ToggleChooseCoins()
    {
        if (!CanSpend || Sending || ShowSendConfirm)
        {
            return;
        }

        ChoosingCoins = !ChoosingCoins;
    }

    partial void OnChoosingCoinsChanged(bool value)
    {
        if (!value)
        {
            _chosenCoins.Clear();
        }

        RebuildCoinChoices();
    }

    /// <summary>Gets the ticked coins (for the checks).</summary>
    internal IReadOnlyCollection<string> ChosenCoinsForCheck => _chosenCoins;

    /// <summary>Returns whether a coin can be picked, meaning it is spendable now: the wallet can spend, the scan
    /// knows its key image, it is not frozen and it has its 10 confirmations.</summary>
    private bool CanChooseCoin(CoinRow row) =>
        CanSpend && IsKeyImage(row.KeyImage) && !row.IsFrozen && !row.IsLocked;

    /// <summary>Returns whether the text is 64 lowercase hex digits, the form wallet-rpc uses for a key image and
    /// the service accepts.</summary>
    private static bool IsKeyImage(string s) => s.Length == 64 && s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    /// <summary>Rebuilds the list from the current coins of the account. A ticked coin that can no longer be spent
    /// (spent, frozen, or moved to another account) is unticked.</summary>
    private void RebuildCoinChoices()
    {
        var spendable = new HashSet<string>(_coinRows.Where(CanChooseCoin).Select(c => c.KeyImage), StringComparer.Ordinal);
        _chosenCoins.IntersectWith(spendable);
        CoinChoices.Clear();
        if (ChoosingCoins)
        {
            foreach (CoinRow row in _coinRows.OrderByDescending(c => c.Output.Amount).ThenBy(c => c.Output.BlockHeight))
            {
                CoinChoices.Add(new CoinChoice(row, CanChooseCoin(row), _chosenCoins.Contains(row.KeyImage), OnCoinChoiceChanged));
            }
        }

        OnPropertyChanged(nameof(HasCoinChoices));
        UpdateChosenSummary();
    }

    private void OnCoinChoiceChanged(CoinChoice choice)
    {
        if (choice.IsChosen && choice.CanChoose)
        {
            _chosenCoins.Add(choice.KeyImage);
        }
        else
        {
            _chosenCoins.Remove(choice.KeyImage);
        }

        UpdateChosenSummary();
    }

    /// <summary>Gets the total of the ticked coins in atomic units.</summary>
    private ulong ChosenAtomic => _coinRows.Where(c => _chosenCoins.Contains(c.KeyImage)).Aggregate(0UL, (sum, c) => sum + c.Output.Amount);

    private void UpdateChosenSummary()
    {
        int n = _chosenCoins.Count;
        ChosenCoinsSummary = n == 0 ? "Nothing selected yet"
            : (n == 1 ? "1 coin" : n.ToString(CultureInfo.InvariantCulture) + " coins")
              + (HideBalances ? string.Empty : $" · {XmrAmount.Format(ChosenAtomic)} XMR");
    }

    /// <summary>Returns the coins a payment about to be reviewed may spend, or none when the wallet picks. Sets the
    /// reason the payment cannot be reviewed when the list is open and nothing is ticked.</summary>
    private string[] ChosenCoinsForSend(out string? problem)
    {
        problem = null;
        if (!ChoosingCoins)
        {
            return [];
        }

        if (_chosenCoins.Count == 0)
        {
            problem = "Select one or more coins to pay with, or press Let the wallet pick.";
            return [];
        }

        return _chosenCoins.ToArray();
    }

    /// <summary>Explains, when a payment from picked coins fails for lack of funds, that only those coins could be
    /// spent.</summary>
    private static string ChosenHint(Exception ex) =>
        ex is MoneroRpcClient.MoneroRpcException rpc && rpc.Message.Contains("money", StringComparison.OrdinalIgnoreCase)
            ? " Only the coins you picked can be spent. Select more, or let the wallet pick."
            : string.Empty;

    /// <summary>Describes what a send-all from picked coins takes, based on the coins wallet-rpc reports as spent
    /// (each of them picked, see <see cref="MoneroWalletService.BuildFromCoinsAsync{T}"/>); it may leave a picked
    /// coin out.</summary>
    internal static string SweptOfChosen(int swept, int chosen)
    {
        string n = chosen.ToString(CultureInfo.InvariantCulture);
        if (swept <= 0 || swept > chosen)
        {
            return chosen == 1 ? "the coin you picked" : $"at most {n} coins you picked";
        }

        if (swept == chosen)
        {
            return chosen == 1 ? "the coin you picked" : $"the {n} coins you picked";
        }

        return $"{swept.ToString(CultureInfo.InvariantCulture)} of the {n} coins you picked";
    }

    /// <summary>Returns the payment message for a total the ticked coins cannot cover.</summary>
    private string ChosenShortText() =>
        $"The coins you picked hold less than that{(HideBalances ? string.Empty : $" ({XmrAmount.Format(ChosenAtomic)} XMR)")}, " +
        "and the network fee is added on top. Select more coins, or let the wallet pick.";

    /// <summary>Builds with <paramref name="build"/>, using only the coins in <paramref name="chosen"/> when there are
    /// any (see <see cref="MoneroWalletService.BuildFromCoinsAsync{T}"/>). The other coins are kept out for the build,
    /// and the frozen list of the vault stays as it is.</summary>
    private Task<T> FromChosenCoinsAsync<T>(uint account, string[] chosen, Func<Task<T>> build, Func<T, IReadOnlyList<string>> spentOf) =>
        chosen.Length == 0
            ? build()
            : _wallet.BuildFromCoinsAsync(account, chosen, _secrets.FrozenKeyImages.ToArray(), build, spentOf, _cts.Token);

    // ------------------------------------------------------------------ coin sources (the review)

    /// <summary>Gets the addresses of this wallet at which the spent coins arrived, with a count for each (labels from
    /// the vault).</summary>
    public ObservableCollection<CoinSource> ConfirmCoinSources { get; } = new();

    /// <summary>Gets whether the review has something to say about the spent coins (their sources, or that they are
    /// unknown).</summary>
    [ObservableProperty] private bool _hasConfirmCoins;

    /// <summary>Gets the line below the sources: that only the picked coins are spent, or that the coins could not be
    /// determined.</summary>
    [ObservableProperty] private string _confirmCoinsNote = string.Empty;

    /// <summary>Gets the notice shown when the coins arrived at addresses with different labels, naming who could link
    /// them. It can be closed and returns with the next review.</summary>
    [ObservableProperty] private string _confirmCoinsLinkNotice = string.Empty;

    /// <summary>Returns the name of a coin address in the review: its label, or else which address it
    /// is.</summary>
    internal string CoinSourceName(uint account, uint index)
    {
        string label = LabelOf(account, index);
        if (label.Length > 0)
        {
            return label;
        }

        return (account, index) switch
        {
            (0, 0) => "Main address",
            (_, 0) => AccountLabel(account) is { Length: > 0 } name ? name + " (account address)" : "Account address",
            _ => "Subaddress #" + index.ToString(CultureInfo.InvariantCulture),
        };
    }

    /// <summary>Returns the names with their counts, in order of first appearance.</summary>
    internal static IReadOnlyList<CoinSource> GroupSources(IEnumerable<string> names)
    {
        var order = new List<string>();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string name in names)
        {
            if (counts.TryGetValue(name, out int n))
            {
                counts[name] = n + 1;
            }
            else
            {
                counts[name] = 1;
                order.Add(name);
            }
        }

        return order.Select(n => new CoinSource(n, counts[n])).ToList();
    }

    /// <summary>Returns the notice for coins that arrived at addresses with different labels, or an empty string for a
    /// single label (or none). Monero rings hide which coins a transaction really spends, so the notice describes a
    /// possible guess rather than a fact.</summary>
    internal static string LinkNotice(IReadOnlyList<CoinSource> sources)
    {
        if (sources.Count < 2)
        {
            return string.Empty;
        }

        const int Named = 4;
        List<string> names = sources.Take(Named).Select(s => s.Name).ToList();
        string list = sources.Count > Named
            ? string.Join(", ", names) + $" and {(sources.Count - Named).ToString(CultureInfo.InvariantCulture)} others"
            : string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1];
        return $"This payment spends coins that arrived at {list}. The people who paid you at those addresses could compare what they know and guess " +
               "that one wallet owns them. Monero makes that far harder than Bitcoin does, but it is still possible. " +
               "To keep them separate, pick coins that arrived at a single address.";
    }

    /// <summary>Fills the coin part of the review for a payment built from <paramref name="account"/> that spends
    /// <paramref name="spentKeyImages"/> (as reported by wallet-rpc). The coins are read once more in every case, so a
    /// review makes the same calls for every wallet and every profile. A failed read leaves the part saying the coins
    /// could not be determined; it is information only and never delays a payment the wallet built.</summary>
    internal async Task ShowSpentCoinsAsync(uint account, IReadOnlyList<string> spentKeyImages, bool chosen)
    {
        IReadOnlyList<OwnedOutput> coins;
        try
        {
            coins = await _wallet.CoinsSpentAsync(account, spentKeyImages, _cts.Token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            SetConfirmCoins(0, [], chosen); // the coins could not be read, so nothing is said about them
            return;
        }

        SetConfirmCoins(spentKeyImages.Count, coins.Select(c => CoinSourceName(c.SubaddrIndex.Major, c.SubaddrIndex.Minor)).ToList(), chosen);
    }

    /// <summary>Sets the coin part of the review: <paramref name="spent"/> coins spent, of which <paramref
    /// name="names"/> were located. Internal so a check can drive it without a backend.</summary>
    internal void SetConfirmCoins(int spent, IReadOnlyList<string> names, bool chosen)
    {
        IReadOnlyList<CoinSource> sources = GroupSources(names);
        ConfirmCoinSources.Clear();
        foreach (CoinSource s in sources)
        {
            ConfirmCoinSources.Add(s);
        }

        int unplaced = Math.Max(0, spent - names.Count);
        var notes = new List<string>();
        if (spent == 0)
        {
            notes.Add("Xrypt could not work out which of your coins this payment spends.");
        }
        else if (unplaced > 0)
        {
            notes.Add(unplaced == 1 ? "1 coin it spends is missing from the coins list." : $"{unplaced.ToString(CultureInfo.InvariantCulture)} coins it spends are missing from the coins list.");
        }

        if (chosen)
        {
            notes.Add("Uses only the coins you picked.");
        }

        ConfirmCoinsNote = string.Join(" ", notes);
        ConfirmCoinsLinkNotice = LinkNotice(sources);
        HasConfirmCoins = true;
    }

    private void ClearConfirmCoins()
    {
        ConfirmCoinSources.Clear();
        ConfirmCoinsNote = string.Empty;
        ConfirmCoinsLinkNotice = string.Empty;
        HasConfirmCoins = false;
    }
}
