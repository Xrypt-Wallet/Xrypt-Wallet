using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Pricing;

namespace Xrypt.App.ViewModels;

/// <summary>One entry of the currency list (Settings, Price rates): "XMR only" or "XMR to CAD".</summary>
public sealed class FiatChoice(string code, string label, bool available)
{
    /// <summary>Gets the currency code ("USD", "CAD", "EUR", "GBP"), or an empty string for XMR
    /// only.</summary>
    public string Code { get; } = code;

    public string Label { get; } = label;

    /// <summary>Gets whether the selected price service quotes this currency. Unquoted currencies are listed but
    /// disabled.</summary>
    public bool Available { get; } = available;

    public static string LabelOf(string code) => code.Length == 0 ? "XMR only" : "XMR to " + code;
}

/// <summary>The balance in a currency below the XMR amount, estimated from a price service the user picked (off by
/// default; service and currency are set in Settings). Payments never use it and stay in XMR.</summary>
public sealed partial class WalletViewModel
{
    /// <summary>Rates older than this are hidden.</summary>
    internal static readonly TimeSpan FiatMaxAge = TimeSpan.FromHours(1);

    /// <summary>Rates older than this are shown dimmed.</summary>
    internal static readonly TimeSpan FiatStaleAfter = TimeSpan.FromMinutes(10);

    /// <summary>Gets whether the setting is on, a service is selected and this is a Mainnet wallet (Stagenet and
    /// Testnet coins are worthless, so no price is shown). Real and decoy wallets behave alike, because only the
    /// setting and the network matter.</summary>
    [ObservableProperty] private bool _fiatAvailable;

    /// <summary>Gets "≈ 1,234.56 CAD" while a usable rate exists, otherwise an empty string (the line below the amount
    /// collapses).</summary>
    [ObservableProperty] private string _fiatText = string.Empty;

    /// <summary>Gets the source and age of the figure for its tooltip, such as "estimated by CoinGecko, 3 min
    /// ago".</summary>
    [ObservableProperty] private string _fiatSource = string.Empty;

    /// <summary>Gets the screen reader text for the figure, such as "Roughly 1,234.56 CAD, estimated by CoinGecko, 3
    /// min ago".</summary>
    [ObservableProperty] private string _fiatName = string.Empty;

    /// <summary>Gets whether the rate is older than <see cref="FiatStaleAfter"/>, so the figure is
    /// dimmed.</summary>
    [ObservableProperty] private bool _fiatStale;

    /// <summary>Gets whether the figure is visible; it is hidden while amounts are
    /// hidden.</summary>
    public bool ShowFiatText => FiatText.Length > 0 && !HideBalances;

    partial void OnBalanceChanged(decimal value) => RefreshFiat();

    partial void OnFiatTextChanged(string value) => OnPropertyChanged(nameof(ShowFiatText));

    private void OnRatesChanged() => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshFiat);

    /// <summary>Runs one turn of the refresh loop: the rate is requested when it is due, on a ready screen in the
    /// foreground. The request is not awaited, because a route that is still coming up must not delay the
    /// refresh.</summary>
    internal void FiatTick(CancellationToken ct)
    {
        bool eligible = _foreground && IsReady && IsMainnetWallet && !_disposed;
        _ = AskForRateAsync(eligible, ct);
        RefreshFiat(); // the age advances
    }

    private static async Task AskForRateAsync(bool eligible, CancellationToken ct)
    {
        try
        {
            await AppServices.Instance.Rates.TickAsync(eligible, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // locked
        }
        catch (Exception ex)
        {
            Log.WarnOnce("rates-tick", "Price rates are stopped: " + ex.GetType().Name);
        }
    }

    /// <summary>Reads the setting, the balance and the rates again and updates the header. A pending answer, a
    /// failed request and an outdated rate all show nothing here; Settings, Price rates explains which one
    /// applies.</summary>
    internal void RefreshFiat()
    {
        AppSettings settings = AppServices.Instance.Settings;
        RateAdapter? adapter = RateAdapters.Find(settings.FiatProvider);
        bool available = settings.FiatRatesEnabled && adapter is not null && IsMainnetWallet;
        FiatAvailable = available;
        string currency = adapter is not null && adapter.Supports(settings.FiatCurrency) ? settings.FiatCurrency : string.Empty;
        RateFeed rates = AppServices.Instance.Rates;
        RateSnapshot? snapshot = rates.Latest; // read once, so the figure and its age come from the same rates
        if (available && currency.Length > 0 && snapshot is not null && snapshot.ProviderId == adapter!.Id
            && snapshot.Rates.TryGetValue(currency, out decimal rate) && rates.AgeOf(snapshot) is var age && age <= FiatMaxAge)
        {
            // An estimate rounded to the cent, formatted with the invariant culture like every
            // figure here.
            string figure = Math.Round(Balance * rate, 2, MidpointRounding.AwayFromZero).ToString("N2", CultureInfo.InvariantCulture) + " " + currency;
            FiatSource = $"estimated by {adapter.Name}, {AgeWords(age)}";
            FiatName = $"Roughly {figure}, {FiatSource}";
            FiatStale = age > FiatStaleAfter;
            FiatText = "≈ " + figure;
            return;
        }

        FiatText = FiatSource = FiatName = string.Empty;
        FiatStale = false;
    }

    /// <summary>Formats an age as "a moment ago", "3 min ago" or "2 h ago".</summary>
    internal static string AgeWords(TimeSpan age) =>
        age < TimeSpan.FromMinutes(1) ? "a moment ago"
        : age < TimeSpan.FromHours(1) ? ((int)age.TotalMinutes).ToString(CultureInfo.InvariantCulture) + " min ago"
        : ((int)age.TotalHours).ToString(CultureInfo.InvariantCulture) + " h ago";
}
