using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using Xrypt.Engine.Pricing;

namespace Xrypt.App.ViewModels;

/// <summary>Settings, Network &amp; privacy, Price rates. Shows the balance in a currency next to XMR (off by default),
/// from a price service picked from a short list. Like the other choices, it waits for Save changes.</summary>
public sealed partial class SettingsViewModel
{
    /// <summary>Gets the names of the available services in order (see <see cref="RateAdapters"/>).</summary>
    public IReadOnlyList<string> FiatProviderNames { get; } = RateAdapters.All.Select(a => a.Name).ToList();

    [ObservableProperty] private bool _fiatRatesEnabled;

    /// <summary>Gets or sets the index of the selected service in <see cref="FiatProviderNames"/>, or -1 when
    /// none is selected.</summary>
    [ObservableProperty] private int _fiatProviderIndex = -1;

    /// <summary>Gets "XMR only" followed by one entry per currency. A currency the selected service does not quote is
    /// listed but disabled.</summary>
    public ObservableCollection<FiatChoice> FiatCurrencyChoices { get; } = new();

    [ObservableProperty] private FiatChoice? _selectedFiatCurrency;

    /// <summary>Gets one line about what the selected service learns, or what to do
    /// first.</summary>
    [ObservableProperty] private string _fiatProviderNote = string.Empty;

    private RateAdapter? ChosenFiatProvider => FiatProviderIndex >= 0 && FiatProviderIndex < RateAdapters.All.Count ? RateAdapters.All[FiatProviderIndex] : null;

    private string ChosenFiatCurrency => ChosenFiatProvider is { } adapter && SelectedFiatCurrency is { } choice && adapter.Supports(choice.Code) ? choice.Code : string.Empty;

    private string _fiatCurrencyKept = string.Empty;

    // Arrow keys or the wheel on the closed box can select a currency the service does not quote. The box would show
    // it while saving silently wrote "XMR only", so the selection returns to the last valid entry.
    partial void OnSelectedFiatCurrencyChanged(FiatChoice? value)
    {
        if (value is { Available: false })
        {
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                SelectedFiatCurrency = FiatCurrencyChoices.FirstOrDefault(c => c.Code == _fiatCurrencyKept && c.Available) ?? FiatCurrencyChoices.FirstOrDefault());
            return;
        }

        _fiatCurrencyKept = value?.Code ?? string.Empty;
        RefreshFiatStatus();
    }

    private void InitializeRates()
    {
        AppSettings s = AppServices.Instance.Settings;
        FiatRatesEnabled = s.FiatRatesEnabled;
        FiatProviderIndex = RateAdapters.All.ToList().FindIndex(a => a.Id == s.FiatProvider);
        RebuildFiatCurrencies(s.FiatCurrency);
        RefreshFiatStatus();
    }

    partial void OnFiatProviderIndexChanged(int value)
    {
        RebuildFiatCurrencies(SelectedFiatCurrency?.Code ?? string.Empty);
        DropNeedProviderMessage();
        RefreshFiatStatus();
    }

    partial void OnFiatRatesEnabledChanged(bool value)
    {
        DropNeedProviderMessage();
        RefreshFiatStatus();
    }

    /// <summary>Gets whether the "pick a service" message refers to a choice that has changed
    /// since.</summary>
    private void DropNeedProviderMessage()
    {
        if (SavedMessage.StartsWith("Pick a price service", StringComparison.Ordinal))
        {
            SavedMessage = string.Empty;
        }
    }

    private void RebuildFiatCurrencies(string wanted)
    {
        RateAdapter? adapter = ChosenFiatProvider;
        FiatCurrencyChoices.Clear();
        FiatCurrencyChoices.Add(new FiatChoice(string.Empty, FiatChoice.LabelOf(string.Empty), true));
        foreach (string code in FiatCurrencies.All)
        {
            FiatCurrencyChoices.Add(new FiatChoice(code, FiatChoice.LabelOf(code), adapter?.Supports(code) == true));
        }

        // A currency the service does not quote is dropped, and the balance is then shown in XMR
        // only.
        SelectedFiatCurrency = FiatCurrencyChoices.FirstOrDefault(c => c.Code == wanted && c.Available) ?? FiatCurrencyChoices[0];
        FiatProviderNote = adapter?.Note ?? "Pick a service to turn this on.";
    }

    /// <summary>Gets the status of the saved choice, such as "Rate from CoinGecko, 3 min ago" or "Requested a moment
    /// ago", or an empty string when nothing is requested (off, no service, XMR only). The wallet header shows only
    /// the figure, so waiting and failure are reported here.</summary>
    [ObservableProperty] private string _fiatStatus = string.Empty;

    /// <summary>The status while the saved route is Direct, on which no rate is ever requested.</summary>
    internal const string NeedsPrivateRouteText = "Needs Tor or a SOCKS proxy.";

    private Avalonia.Threading.DispatcherTimer? _ratesTimer;

    /// <summary>Gets or sets whether Settings is visible; while it is, the status line follows the rates and its
    /// age advances.</summary>
    internal void WatchRates()
    {
        UnwatchRates();
        AppServices.Instance.Rates.Changed += OnRatesChanged;
        _ratesTimer = new Avalonia.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        _ratesTimer.Tick += (_, _) => RefreshFiatStatus();
        _ratesTimer.Start();
        RefreshFiatStatus();
    }

    internal void UnwatchRates()
    {
        AppServices.Instance.Rates.Changed -= OnRatesChanged;
        _ratesTimer?.Stop();
        _ratesTimer = null;
    }

    private void OnRatesChanged() => Avalonia.Threading.Dispatcher.UIThread.Post(RefreshFiatStatus);

    internal void RefreshFiatStatus()
    {
        AppSettings s = AppServices.Instance.Settings;
        RateAdapter? adapter = RateAdapters.Find(s.FiatProvider);
        // The line describes the saved choice, so it stays empty while a different, unsaved choice is selected.
        if (RatesDirty || !s.FiatRatesEnabled || adapter is null || !adapter.Supports(s.FiatCurrency))
        {
            FiatStatus = string.Empty;
            return;
        }

        if (!s.UseBuiltInTor && s.ProxyAddress.Trim().Length == 0)
        {
            FiatStatus = NeedsPrivateRouteText; // a rate is requested only over Tor or a SOCKS proxy, never directly
            return;
        }

        RateFeed rates = AppServices.Instance.Rates;
        RateSnapshot? snapshot = rates.Latest;
        if (snapshot is not null && snapshot.ProviderId == adapter.Id)
        {
            TimeSpan age = rates.AgeOf(snapshot);
            string last = $"Rate from {adapter.Name}, {WalletViewModel.AgeWords(age)}";
            FiatStatus = age > WalletViewModel.FiatMaxAge ? last + ": too old to display"
                : rates.LastFailed ? last + ". The latest request failed."
                : last;
            return;
        }

        FiatStatus = rates.LastFailed ? "The latest request failed: no rate is shown until one succeeds"
            : rates.IsAsking ? "Requested a moment ago"
            : "No rate yet: one is requested while a Mainnet wallet is open";
    }

    /// <summary>Gets whether the choice made here differs from the saved one.</summary>
    private bool RatesDirty
    {
        get
        {
            AppSettings s = AppServices.Instance.Settings;
            return FiatRatesEnabled != s.FiatRatesEnabled
                   || (ChosenFiatProvider?.Id ?? string.Empty) != s.FiatProvider
                   || ChosenFiatCurrency != s.FiatCurrency;
        }
    }

    /// <summary>Gets whether price rates are on without a service, which would request nothing and therefore is not
    /// saved.</summary>
    private bool RatesNeedProvider => FiatRatesEnabled && ChosenFiatProvider is null;
}
