using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;

namespace Xrypt.App.ViewModels;

/// <summary>The suggestion next to the restore height in the wallet info: a later block that keeps every unspent coin,
/// and the way back to the first height. Both end in <see cref="SetRestoreHeightAsync"/>, which warns, asks twice for a
/// raise and saves.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>Gets the suggestion, or why there is none.</summary>
    [ObservableProperty] private string _scanStartText = string.Empty;

    /// <summary>Gets the suggested restore height, or 0 when there is none.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSuggestedHeight))] private ulong _suggestedHeight;

    public bool HasSuggestedHeight => SuggestedHeight > 0;

    /// <summary>Gets whether the restore height was raised, so payments between the first height and it are left
    /// out.</summary>
    public bool HasFirstHeight => _secure is null && _secrets.RestoreHeight > _secrets.LowestRestoreHeight;

    public string FirstHeightText =>
        $"First height: {_secrets.LowestRestoreHeight.ToString("N0", CultureInfo.InvariantCulture)}. Note it with your {(_secrets.Kind == WalletKind.Seed ? "seed" : "keys")}.";

    /// <summary>Changes with every look at the coins and whenever the box closes, so a slow answer for an earlier one is
    /// dropped.</summary>
    private int _scanStartEpoch;

    /// <summary>How long reading the coins of every account may take.</summary>
    private static readonly TimeSpan ReadScanTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Gets or sets what reads the coins instead (for the checks, since a screen without a backend has
    /// none).</summary>
    internal Func<Task<WalletScan?>>? ReadScanForCheck { get; set; }

    /// <summary>Reads what the wallet holds over all accounts, or returns null when that fails.</summary>
    private async Task<WalletScan?> ReadScanAsync()
    {
        if (ReadScanForCheck is { } read)
        {
            return await read();
        }

        if (!IsReady)
        {
            return null;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(ReadScanTimeout);
            return await _wallet.ReadScanAsync(timeout.Token);
        }
        catch (Exception ex)
        {
            Log.InfoOnce("scan-start", "The coins of all accounts could not be read: " + ex.GetType().Name);
            return null;
        }
    }

    /// <summary>Returns the restore height that keeps every unspent coin of <paramref name="scan"/>, or why there is none.
    /// A payment that may have left counts as a recent one, and so does a node that is still syncing as a scan that is
    /// behind.</summary>
    private ScanStart SuggestFrom(WalletScan? scan) =>
        scan is null ? new ScanStart(ScanStartKind.Unclear)
        : _node.StillSyncing ? new ScanStart(ScanStartKind.NotSynced)
        : SendNeedsCheck || _secrets.Payments.Values.Any(p => p.NeedsCheck) ? new ScanStart(ScanStartKind.RecentSend)
        : RestoreHeights.ForUnspent(scan, _secrets.RestoreHeight, DaemonHeight, _secrets.Network, NowForCheck());

    /// <summary>Forgets the suggestion.</summary>
    private void ClearScanStart()
    {
        _scanStartEpoch++;
        SuggestedHeight = 0;
        ScanStartText = string.Empty;
    }

    /// <summary>Looks for a later start when the restore height box opens.</summary>
    private async Task ShowScanStartAsync()
    {
        ClearScanStart();
        if (_secure is not null)
        {
            return; // its restore height is fixed while it is open
        }

        if (!CanSpend)
        {
            ScanStartText = "A watch-only wallet cannot tell which coins were spent, so no later block is suggested.";
            return;
        }

        int epoch = _scanStartEpoch;
        ScanStartText = "Looking for your oldest unspent coin…";
        WalletScan? scan = await ReadScanAsync();
        if (epoch != _scanStartEpoch || _disposed)
        {
            return;
        }

        ScanStart start = SuggestFrom(scan);
        SuggestedHeight = start.Height;
        ScanStartText = start.Kind switch
        {
            ScanStartKind.Suggested => Suggestion(scan!, start.Height),
            ScanStartKind.NothingToGain => "No later block is suggested: the scan already starts close to your oldest unspent coin.",
            ScanStartKind.NoCoins => "No later block is suggested: this wallet holds no unspent coin.",
            ScanStartKind.NotSynced => "A later block can be suggested once the wallet is synced.",
            ScanStartKind.RecentSend => "A later block can be suggested about a day after your last payment.",
            _ => "Your coins could not be checked just now, so no later block is suggested. Press Cancel, then Change to try again.",
        };
    }

    private string Suggestion(WalletScan scan, ulong height)
    {
        string blocks = (height - _secrets.RestoreHeight).ToString("N0", CultureInfo.InvariantCulture);
        string saves = _profile.KeepsSyncProgressOf(WalletId)
            ? $"A full scan skips about {blocks} blocks (Remember sync progress is on, so most unlocks need none)."
            : $"Each unlock skips about {blocks} blocks.";
        return $"Suggested: block {height.ToString("N0", CultureInfo.InvariantCulture)}, before your oldest unspent coin. {saves} {RowsGone(scan, height)}";
    }

    private static string RowsGone(WalletScan scan, ulong height) => scan.HistoryHeights.Count(h => h < height) switch
    {
        0 => "No payment leaves History.",
        1 => "1 payment leaves History.",
        int n => $"{n.ToString("N0", CultureInfo.InvariantCulture)} payments leave History.",
    };

    /// <summary>Puts the suggested block in the box and asks for it, which shows the warning. Set confirms.</summary>
    [RelayCommand]
    private async Task UseSuggestedHeightAsync()
    {
        if (SuggestedHeight > 0 && SetRestoreHeightCommand.CanExecute(null))
        {
            NewRestoreHeightText = SuggestedHeight.ToString("N0", CultureInfo.InvariantCulture);
            await SetRestoreHeightCommand.ExecuteAsync(null);
        }
    }

    /// <summary>Goes back to the first height, which finds the whole history again. It needs no warning, like any lower
    /// height.</summary>
    [RelayCommand]
    private async Task ScanFromFirstHeightAsync()
    {
        if (HasFirstHeight && SetRestoreHeightCommand.CanExecute(null))
        {
            NewRestoreHeightText = _secrets.LowestRestoreHeight.ToString("N0", CultureInfo.InvariantCulture);
            await SetRestoreHeightCommand.ExecuteAsync(null);
        }
    }

    /// <summary>What a raise to one height does to the wallet, as far as its coins tell. The second press goes ahead only
    /// when this is still what the first one said.</summary>
    private readonly record struct RaiseEffect(ulong Height, bool KeepsCoins, int HiddenCoins);

    private RaiseEffect EffectOf(ulong height, WalletScan scan)
    {
        ScanStart start = CanSpend ? SuggestFrom(scan) : default;
        return new RaiseEffect(height, start.Kind == ScanStartKind.Suggested && height <= start.Height,
            CanSpend ? scan.UnspentHeights.Count(h => h != 0 && h < height) : 0);
    }

    /// <summary>Says what raising the restore height hides.</summary>
    private string RaiseWarning(RaiseEffect effect, WalletScan scan)
    {
        string height = effect.Height.ToString("N0", CultureInfo.InvariantCulture);
        string hides = $"Raising it to {height} hides each payment this wallet received before that block: ";
        int older = scan.HistoryHeights.Count(h => h < effect.Height);
        string known = older == 0 ? string.Empty
            : older == 1 ? "1 payment already in History is older than that block. "
            : $"{older.ToString("N0", CultureInfo.InvariantCulture)} payments already in History are older than that block. ";
        if (effect.KeepsCoins)
        {
            return hides + "History leaves them out until you lower it again. " + known +
                   "Every unspent coin the scan found is in a later block, so the balance stays the same. " +
                   "If your node held back an old payment, that one stays hidden too. Press Set again to raise it.";
        }

        string coins = effect.HiddenCoins == 0 ? string.Empty
            : effect.HiddenCoins == 1 ? "1 coin you have not spent is among them, so the balance drops. "
            : $"{effect.HiddenCoins.ToString("N0", CultureInfo.InvariantCulture)} coins you have not spent are among them, so the balance drops. ";
        string partly = _node.StillSyncing || scan.Height + 1 < DaemonHeight
            ? "The scan is not finished, so there can be more. " : string.Empty;
        return hides + "History, Coins and the balance leave them out until you lower it again. " + known + coins + partly +
               (_secrets.Kind switch
               {
                   WalletKind.Seed when SeedNeedsPassphrase => "The funds remain yours, and the seed with its passphrase still restores them. ",
                   WalletKind.Seed => "The funds remain yours, and the seed still restores them. ",
                   WalletKind.Keys => "The funds remain yours, and the keys still restore them. ",
                   _ => "The funds are not touched. ",
               }) + "Press Set again to raise it.";
    }
}
