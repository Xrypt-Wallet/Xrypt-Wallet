using System.Net;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Money;
using Xrypt.Engine.Pricing;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the centered balance block in the wallet header and the balance in a currency, which is off by
/// default, comes from a service the user chose, is an estimate, hides with the eye and is the same for every wallet.
/// No service is contacted; the answers are recorded sample bodies.</summary>
internal static partial class Program
{
    private const string FiatGeckoBody = """{"monero":{"usd":152.31,"cad":209.5,"eur":140.12,"gbp":120.07}}""";

    private sealed class FiatRates(FiatRig rig) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            rig.Requests.Add(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(rig.Body, Encoding.UTF8, "application/json") });
        }
    }

    /// <summary>Replaces the rate feed of the app with one on a fake service, a fake route and a clock the check moves.
    /// The settings it reads are restored afterwards.</summary>
    private sealed class FiatRig : IDisposable
    {
        private readonly RateFeed _original = AppServices.Instance.Rates;
        private readonly (bool Enabled, string Provider, string Currency) _saved;

        public List<Uri> Requests { get; } = new();

        public string Body { get; set; } = FiatGeckoBody;

        public long Now { get; set; } = SteadyClock.Now();

        public RateFeed Feed { get; }

        public FiatRig()
        {
            AppSettings s = AppServices.Instance.Settings;
            _saved = (s.FiatRatesEnabled, s.FiatProvider, s.FiatCurrency);
            Feed = new RateFeed(() => s.FiatRatesEnabled, () => s.FiatProvider, () => s.FiatCurrency,
                _ => Task.FromResult<string?>("127.0.0.1:9050"), new RateFetcher(_ => new HttpClient(new FiatRates(this))), () => Now);
            AppServices.Instance.Rates = Feed;
        }

        public void Advance(int ms) => Now += SteadyClock.DelayTicks(ms);

        public void Dispose()
        {
            AppServices.Instance.Rates = _original;
            AppSettings s = AppServices.Instance.Settings;
            (s.FiatRatesEnabled, s.FiatProvider, s.FiatCurrency) = _saved;
            AppServices.Instance.SaveSettings();
            Feed.Dispose();
        }
    }

    private static WalletViewModel FiatWallet(string name, MoneroNetwork network = MoneroNetwork.Mainnet)
    {
        var secrets = new WalletCredentials { Name = name, Network = network, Address = SampleAddress('4', 61) };
        var profile = new WalletProfile { Wallets = { secrets }, ActiveWalletId = secrets.Id };
        return Fill(ProfileViewModel.ForPreview(profile).Start());
    }

    private static double CenterOf(Control control, Visual root) =>
        control.TransformToVisual(root) is { } m ? new Rect(control.Bounds.Size).TransformToAABB(m).Center.X : double.NaN;

    private static Control? ByName(Visual root, string name) => root.GetVisualDescendants().OfType<Control>().FirstOrDefault(c => c.Name == name);

    private static void CheckFiatBalance(string outDir)
    {
        CheckBalanceBlockIsCentered(outDir);
        CheckFiatBalanceInTheHeader(outDir);
        CheckFiatSettingsCard(outDir);
    }

    /// <summary>Returns the names of the parts of the balance block in order. The block holds the label, the amount row
    /// and the value line, and nothing else.</summary>
    private static string[] BlockParts(Window window)
    {
        Panel block = (Panel)ByName(window, "BalanceBlock")!;
        return block.Children.Select(c => c.Name ?? c.GetType().Name).ToArray();
    }

    /// <summary>Checks that the balance block sits in the middle of the header card and holds only the label, the amount
    /// with its eye and, with a rate, the value under it, with no drop-down, provider, "estimate" or "Checking the rate".
    /// The maturing and frozen amounts sit in a row of their own under it, and only when they differ from the
    /// balance. In both themes the wallet switcher and the account picker stay on the left, Refresh and Lock on the right.</summary>
    private static void CheckBalanceBlockIsCentered(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = FiatWallet("Main Purse");
            vm.Accounts.Add(new AccountChoice(1, "Studio")); // the account picker, which sits in the bar
            Window window = ShowWallet(vm);
            try
            {
                Control bar = ByName(window, "WalletBar")!;
                Control block = ByName(window, "BalanceBlock")!;
                Control badges = ByName(window, "BalanceBadges")!;
                double middle = CenterOf(bar, window);
                bool Shown(string id) => FindIn<Control>(window, id) is { IsEffectivelyVisible: true };

                // With maturing funds the amount row comes first, then the maturing amount under the block.
                var rows = ((Panel)block).Children.OfType<Control>().Where(c => c.IsEffectivelyVisible).ToList();
                foreach (Control row in rows.Append(block).Append(badges).Append(ByName(window, "AmountRow")!).Append(ByName(window, "SyncLine")!))
                {
                    double x = CenterOf(row, window);
                    if (Math.Abs(x - middle) > 2.5)
                    {
                        failed.Add($"{theme}: {row.GetType().Name} {row.Name} is centered at {x:F1}, the card's middle is {middle:F1}");
                    }
                }

                string[] parts = BlockParts(window);
                if (!parts.SequenceEqual(new[] { "TextBlock", "AmountRow", "FiatRow" }) || Shown("Wallet.Fiat"))
                {
                    failed.Add($"{theme}: the block holds [{string.Join(", ", parts)}], value line shown={Shown("Wallet.Fiat")} with price rates off");
                }

                if (block.GetVisualDescendants().OfType<ComboBox>().Any() || badges.GetVisualDescendants().OfType<ComboBox>().Any())
                {
                    failed.Add($"{theme}: a drop-down in the balance block or its badges");
                }

                Control amount = FindIn<Control>(window, "Wallet.Balance")!;
                Control hide = FindIn<Control>(window, "Wallet.HideBalances")!;
                if (amount.Bounds.Width < 40 || !hide.IsEffectivelyVisible || !badges.IsEffectivelyVisible || Shown("Wallet.Spendable") || !Shown("Wallet.Maturing") || Shown("Wallet.Frozen"))
                {
                    failed.Add($"{theme}: maturing: amount {amount.Bounds.Width:F0} px, eye={hide.IsEffectivelyVisible}, badges row={badges.IsEffectivelyVisible}, spendable={Shown("Wallet.Spendable")}, maturing={Shown("Wallet.Maturing")}, frozen={Shown("Wallet.Frozen")}");
                }

                if (BoxIn(badges, window).Top < BoxIn(block, window).Bottom - 0.5 || BoxIn(ByName(window, "SyncLine")!, window).Top < BoxIn(badges, window).Bottom)
                {
                    failed.Add($"{theme}: the badges row is not between the block and the sync line");
                }

                if (!Shown("Wallet.Account") || BoxIn(FindIn<Control>(window, "Wallet.Account")!, window).Bottom > BoxIn(bar, window).Bottom + 0.5)
                {
                    failed.Add($"{theme}: the account picker is not in the wallet bar");
                }

                Control switcher = FindIn<Control>(window, "Wallet.Switcher")!;
                Control lockButton = FindIn<Control>(window, "Wallet.Lock")!;
                Rect switcherBox = new Rect(switcher.Bounds.Size).TransformToAABB(switcher.TransformToVisual(bar)!.Value);
                Rect lockBox = new Rect(lockButton.Bounds.Size).TransformToAABB(lockButton.TransformToVisual(bar)!.Value);
                if (switcherBox.Left > 2 || lockBox.Right < bar.Bounds.Width - 2)
                {
                    failed.Add($"{theme}: the bar's own items moved (switcher at {switcherBox.Left:F0}, lock ends {lockBox.Right:F0} of {bar.Bounds.Width:F0})");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-balance-centered" : "wallet-balance-centered-light");

                // With everything spendable and nothing frozen there are no badges, only the amount with its eye.
                vm.UnlockedBalance = vm.Balance;
                Settle();
                if (badges.IsEffectivelyVisible || Shown("Wallet.Spendable") || Shown("Wallet.Maturing"))
                {
                    failed.Add($"{theme}: all spendable: badges row shown={badges.IsEffectivelyVisible}");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-balance-plain" : "wallet-balance-plain-light");

                // With a frozen coin the balance stays what wallet-rpc reports, and the row says only "N XMR frozen".
                decimal before = vm.Balance;
                vm.FrozenAtomic = 2_500_000_000_000;
                Settle();
                string frozen = FindIn<TextBlock>(window, "Wallet.Frozen")?.Text ?? string.Empty;
                if (!badges.IsEffectivelyVisible || !Shown("Wallet.Frozen") || Shown("Wallet.Spendable") || frozen != "2.5 XMR frozen" || vm.Balance != before
                    || Math.Abs(CenterOf(badges, window) - middle) > 2.5)
                {
                    failed.Add($"{theme}: frozen: row shown={badges.IsEffectivelyVisible}, text '{frozen}', spendable shown={Shown("Wallet.Spendable")}, balance {vm.Balance} (was {before})");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-balance-frozen" : "wallet-balance-frozen-light");
            }
            finally
            {
                window.Close();
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        Expect(failed.Count == 0,
            "Balance block ok: the block holds the label, the amount with its eye and the value line, centered in both themes, with no drop-down; badges get their own row only when they differ from the balance (spendable and maturing, or \"N XMR frozen\" with the balance as reported); the account picker is in the bar.",
            "Balance block: " + string.Join("; ", failed));
    }

    /// <summary>Checks the value in a currency under the amount. Nothing shows (the line collapses) while off, with XMR
    /// only, before the first answer and after a failed one. With a good rate it reads "about 1,234.56 EUR" with the
    /// approximation sign, centered, named and tipped with its source and age; it dims after 10 minutes and goes after an
    /// hour or with the eye; a decoy shows it as a real wallet does; Stagenet shows none. The header never says
    /// "Checking the rate".</summary>
    private static void CheckFiatBalanceInTheHeader(string outDir)
    {
        var failed = new List<string>();
        AppSettings settings = AppServices.Instance.Settings;
        using var rig = new FiatRig();
        settings.FiatRatesEnabled = false;
        settings.FiatProvider = "coingecko";
        settings.FiatCurrency = "";
        WalletViewModel vm = FiatWallet("Main Purse");
        WalletViewModel decoy = FiatWallet("Cover wallet");
        Window window = ShowWallet(vm);
        try
        {
            bool Shown(string id) => FindIn<Control>(window, id) is { IsEffectivelyVisible: true };
            bool HeaderSays(string words) => ByName(window, "BalanceBlock")!.GetVisualDescendants().OfType<TextBlock>()
                .Any(t => t.IsEffectivelyVisible && (t.Text ?? t.Inlines?.Text ?? string.Empty).Contains(words, StringComparison.Ordinal));
            Control fiatRow = ByName(window, "FiatRow")!;

            // While off nothing shows (the row collapses) and nothing is asked, however many turns the loop takes.
            vm.OnForeground();
            for (int i = 0; i < 3; i++)
            {
                vm.FiatTick(CancellationToken.None);
                rig.Advance(RateFeed.IntervalMs);
            }

            Settle();
            if (Shown("Wallet.Fiat") || fiatRow.Bounds.Height > 0.5 || rig.Requests.Count != 0)
            {
                failed.Add($"off: row shown={Shown("Wallet.Fiat")} ({fiatRow.Bounds.Height:F0} px), requests={rig.Requests.Count}");
            }

            // On with XMR only, still nothing shows and nothing is asked.
            settings.FiatRatesEnabled = true;
            rig.Feed.Refresh();
            PumpUntil(() => vm.FiatAvailable);
            vm.FiatTick(CancellationToken.None);
            Pump(100);
            Settle();
            if (Shown("Wallet.Fiat") || rig.Requests.Count != 0 || BlockParts(window).Contains("ComboBox"))
            {
                failed.Add($"on, XMR only: row shown={Shown("Wallet.Fiat")}, requests={rig.Requests.Count}");
            }

            // With a currency chosen in Settings and the wallet behind another, nothing is asked or shown, and no "Checking the rate".
            settings.FiatCurrency = "EUR";
            rig.Feed.Refresh();
            vm.OnBackground();
            vm.FiatTick(CancellationToken.None);
            Pump(100);
            Settle();
            if (rig.Requests.Count != 0 || Shown("Wallet.Fiat") || HeaderSays("Checking") || HeaderSays("unavailable"))
            {
                failed.Add($"before the first answer: requests={rig.Requests.Count}, row shown={Shown("Wallet.Fiat")}");
            }

            // In front and ready, one request carries every currency and the value shows under the amount.
            vm.OnForeground();
            vm.FiatTick(CancellationToken.None);
            if (!PumpUntil(() => vm.FiatText.Length > 0))
            {
                failed.Add($"no value after the ask ({rig.Requests.Count} requests)");
            }

            Settle();
            decimal expected = Math.Round(vm.Balance * 140.12m, 2, MidpointRounding.AwayFromZero);
            string figure = expected.ToString("N2", System.Globalization.CultureInfo.InvariantCulture) + " EUR";
            string expectedText = (char)0x2248 + " " + figure; // the approximation sign
            TextBlock value = FindIn<TextBlock>(window, "Wallet.FiatText")!;
            if (vm.FiatText != expectedText || value.Text != expectedText || !Shown("Wallet.FiatText") || vm.FiatStale)
            {
                failed.Add($"value: '{vm.FiatText}' (expected '{expectedText}'), stale={vm.FiatStale}");
            }

            if (rig.Requests.Count != 1 || !rig.Requests[0].Query.Contains("vs_currencies=usd,cad,eur,gbp", StringComparison.Ordinal))
            {
                failed.Add($"requests: {string.Join(" ", rig.Requests)}");
            }

            string announced = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(value).GetName();
            string tip = ToolTip.GetTip(value) as string ?? string.Empty;
            if (announced != $"Roughly {figure}, estimated by CoinGecko, a moment ago" || tip != "estimated by CoinGecko, a moment ago")
            {
                failed.Add($"the value is announced as '{announced}', tipped '{tip}'");
            }

            if (Math.Abs(CenterOf(fiatRow, window) - CenterOf(ByName(window, "WalletBar")!, window)) > 2.5 || value.TextLayout.TextLines.Count != 1)
            {
                failed.Add($"the value line is centered at {CenterOf(fiatRow, window):F1}, {value.TextLayout.TextLines.Count} line(s)");
            }

            string[] parts = BlockParts(window);
            if (!parts.SequenceEqual(new[] { "TextBlock", "AmountRow", "FiatRow" }) || HeaderSays("CoinGecko") || HeaderSays("estimate"))
            {
                failed.Add($"with a rate the block holds [{string.Join(", ", parts)}], or names the service in the header");
            }

            SaveShot(window, outDir, "wallet-fiat");
            AppTheme.Apply(AppTheme.Light);
            Settle();
            if (Math.Abs(CenterOf(fiatRow, window) - CenterOf(ByName(window, "WalletBar")!, window)) > 2.5)
            {
                failed.Add($"light: the value line is centered at {CenterOf(fiatRow, window):F1}");
            }

            SaveShot(window, outDir, "wallet-fiat-light");
            AppTheme.Apply(AppTheme.Dark);
            Settle();

            // The eye hides the value and shows it again.
            vm.HideBalances = true;
            Settle();
            if (Shown("Wallet.Fiat") || Shown("Wallet.FiatText"))
            {
                failed.Add("hidden amounts: the value still shows");
            }

            SaveShot(window, outDir, "wallet-fiat-hidden");
            vm.HideBalances = false;
            Settle();
            if (!Shown("Wallet.FiatText"))
            {
                failed.Add("the value did not come back with the amounts");
            }

            // A decoy wallet converts as a real one does, with the same value, name and tip for the same balance.
            decoy.RefreshFiat();
            if (!decoy.FiatAvailable || decoy.FiatText != vm.FiatText || decoy.FiatName != vm.FiatName || decoy.FiatSource != vm.FiatSource)
            {
                failed.Add($"a second wallet differs: '{decoy.FiatText}' / '{decoy.FiatName}' against '{vm.FiatText}' / '{vm.FiatName}'");
            }

            // Past 10 minutes the value dims, with its age in the name and tip; past an hour it is gone.
            rig.Advance(11 * 60_000 + 5_000);
            vm.RefreshFiat();
            Settle();
            if (vm.FiatText != expectedText || !vm.FiatStale || !value.Classes.Contains("stale") || vm.FiatSource != "estimated by CoinGecko, 11 min ago"
                || ColorOf(value.Foreground) != ThemeColor(window, "TextTertiary"))
            {
                failed.Add($"stale: '{vm.FiatText}' / '{vm.FiatSource}', dimmed={value.Classes.Contains("stale")}");
            }

            SaveShot(window, outDir, "wallet-fiat-stale");
            rig.Advance(50 * 60_000);
            vm.RefreshFiat();
            Settle();
            if (vm.FiatText.Length != 0 || Shown("Wallet.Fiat") || HeaderSays("unavailable"))
            {
                failed.Add($"too old: '{vm.FiatText}', row shown={Shown("Wallet.Fiat")}");
            }

            // Locking drops the rate, so nothing shows, and there is still no "Checking the rate".
            rig.Feed.Reset();
            vm.RefreshFiat();
            Settle();
            if (rig.Feed.Latest is not null || vm.FiatText.Length != 0 || Shown("Wallet.Fiat") || HeaderSays("Checking"))
            {
                failed.Add($"after the lock: rates kept={rig.Feed.Latest is not null}, '{vm.FiatText}'");
            }

            // A service without the chosen currency shows nothing.
            settings.FiatProvider = "kraken";
            settings.FiatCurrency = "CAD";
            rig.Feed.Refresh();
            Pump(100);
            vm.RefreshFiat();
            if (vm.FiatText.Length != 0)
            {
                failed.Add($"Kraken with CAD shows '{vm.FiatText}'");
            }

            // Stagenet coins are worth nothing, so no price is shown there.
            WalletViewModel stage = FiatWallet("Test coins", MoneroNetwork.Stagenet);
            settings.FiatProvider = "coingecko";
            stage.RefreshFiat();
            if (stage.FiatAvailable || stage.FiatText.Length > 0)
            {
                failed.Add($"Stagenet shows a price: available={stage.FiatAvailable}, '{stage.FiatText}'");
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
            window.Close();
        }

        Expect(failed.Count == 0,
            "Currency value ok: the line stays collapsed while off, with XMR only, before the first answer and after the lock; one request covers the four currencies; the approximate value then sits alone under the amount, centered in both themes, named and tipped with its service and age; it dims after 10 minutes and goes after an hour or with the eye; a decoy matches; Stagenet shows none; the header never reads \"Checking the rate\".",
            "Currency value: " + string.Join("; ", failed));
    }

    /// <summary>Checks the Price rates card under Network and privacy in Settings. It holds the switch (off by default),
    /// the service and currency choices behind it, a line on what each service learns and a plain sentence on who sees
    /// what, and it is saved with the rest.</summary>
    private static void CheckFiatSettingsCard(string outDir)
    {
        var failed = new List<string>();
        AppSettings settings = AppServices.Instance.Settings;
        using var rig = new FiatRig();
        string savedProxy = settings.ProxyAddress;
        bool savedTor = settings.UseBuiltInTor;
        settings.UseBuiltInTor = false;
        settings.ProxyAddress = string.Empty;
        settings.FiatRatesEnabled = false;
        settings.FiatProvider = "";
        settings.FiatCurrency = "";
        var vm = new SettingsViewModel { Section = SettingsSection.Network };
        Window window = ShowSettings(vm);
        try
        {
            SettingsView view = window.GetVisualDescendants().OfType<SettingsView>().First();
            Control? card = SettingsPart<Control>(window, "Settings.RatesCard");
            ToggleSwitch? toggle = SettingsPart<ToggleSwitch>(window, "Settings.FiatRates");
            Control? options = SettingsPart<Control>(window, "Settings.RatesOptions");
            HelpNote? privacy = SettingsPart<HelpNote>(window, "Settings.RatesPrivacy");
            if (card is null || toggle is null || options is null || privacy is null)
            {
                Expect(false, string.Empty, "Price rates card: the card, its switch, its options or its sentence is missing");
                return;
            }

            if (view.SectionOf(card) != SettingsSection.Network || !card.IsEffectivelyVisible)
            {
                failed.Add($"the card is in group {view.SectionOf(card)}, visible={card.IsEffectivelyVisible}");
            }

            if (toggle.IsChecked == true || options.IsEffectivelyVisible || vm.IsDirty)
            {
                failed.Add($"untouched: switch on={toggle.IsChecked}, options shown={options.IsEffectivelyVisible}, dirty={vm.IsDirty}");
            }

            // The full sentence is the explanation behind the "i" of the note under the card, which shows with the switch off.
            string sentence = privacy.Detail ?? string.Empty;
            string announced = Avalonia.Automation.AutomationProperties.GetHelpText(privacy.InfoButton) ?? string.Empty;
            if (!privacy.IsEffectivelyVisible || announced != sentence || !sentence.Contains("exit IP address", StringComparison.Ordinal) || !sentence.Contains("Direct connections disable price updates", StringComparison.Ordinal)
                || !sentence.Contains("exclude wallet addresses and balances", StringComparison.Ordinal) || sentence.Contains('\u2014'))
            {
                failed.Add("the sentence on who sees what is missing, or shows only with the switch on");
            }

            if (Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(toggle).GetName() != "Price rates")
            {
                failed.Add("the switch is not announced as 'Price rates'");
            }

            // Turned on in the screen and not yet saved, the options appear and nothing is chosen for the user.
            vm.FiatRatesEnabled = true;
            Pump(200);
            ComboBox provider = SettingsPart<ComboBox>(window, "Settings.FiatProvider")!;
            ComboBox currency = SettingsPart<ComboBox>(window, "Settings.FiatCurrency")!;
            if (!options.IsEffectivelyVisible || provider.SelectedIndex != -1 || provider.ItemCount != 3 || currency.ItemCount != 5 || !vm.IsDirty || !vm.NetworkDirty)
            {
                failed.Add($"on: options shown={options.IsEffectivelyVisible}, chosen service {provider.SelectedIndex}, services {provider.ItemCount}, currencies {currency.ItemCount}, dirty={vm.IsDirty}, network dirty={vm.NetworkDirty}");
            }

            if (!vm.FiatProviderNames.SequenceEqual(new[] { "CoinGecko", "Coinpaprika", "Kraken" }))
            {
                failed.Add("the services are [" + string.Join(", ", vm.FiatProviderNames) + "]");
            }

            // On with no service, it is not saved.
            Run(vm.SaveCommand.ExecuteAsync(null));
            if (settings.FiatRatesEnabled || !vm.SavedMessage.StartsWith("Pick a price service", StringComparison.Ordinal))
            {
                failed.Add($"saved with no service: on={settings.FiatRatesEnabled}, message '{vm.SavedMessage}'");
            }

            // Each service says what it learns, and a service without a currency disables it and drops that choice.
            for (int i = 0; i < RateAdapters.All.Count; i++)
            {
                vm.FiatProviderIndex = i;
                Pump(100);
                string note = SettingsPart<TextBlock>(window, "Settings.FiatProviderNote")!.Text ?? string.Empty;
                if (!note.Contains(RateAdapters.All[i].Name, StringComparison.Ordinal) || !note.Contains("exit address", StringComparison.Ordinal))
                {
                    failed.Add($"{RateAdapters.All[i].Name}: note '{note}'");
                }
            }

            if (vm.SavedMessage.Length > 0)
            {
                failed.Add($"the refusal '{vm.SavedMessage}' stayed after a service was chosen");
            }

            vm.FiatProviderIndex = 0;
            vm.SelectedFiatCurrency = vm.FiatCurrencyChoices.First(c => c.Code == "CAD");
            vm.FiatProviderIndex = 2; // Kraken
            if (vm.SelectedFiatCurrency?.Code != string.Empty || vm.FiatCurrencyChoices.Count(c => !c.Available) != 2)
            {
                failed.Add($"Kraken: currency kept '{vm.SelectedFiatCurrency?.Code}', disabled {vm.FiatCurrencyChoices.Count(c => !c.Available)}");
            }

            vm.SelectedFiatCurrency = vm.FiatCurrencyChoices.First(c => c.Code == "EUR");
            Pump(200);
            card.BringIntoView();
            Pump(300);
            Shoot(window, Path.Combine(outDir, "settings-price-rates.png"));
            AppTheme.Apply(AppTheme.Light);
            Settle();
            Shoot(window, Path.Combine(outDir, "settings-price-rates-light.png"));
            AppTheme.Apply(AppTheme.Dark);
            Settle();

            // It is saved with the rest, and the header reads it.
            Run(vm.SaveCommand.ExecuteAsync(null));
            if (!settings.FiatRatesEnabled || settings.FiatProvider != "kraken" || settings.FiatCurrency != "EUR" || vm.IsDirty)
            {
                failed.Add($"saved: on={settings.FiatRatesEnabled}, service '{settings.FiatProvider}', currency '{settings.FiatCurrency}', dirty={vm.IsDirty}, message '{vm.SavedMessage}'");
            }

            // The status line under the choices carries what the header does not show: waiting, failed, or the age of the rate.
            string Status()
            {
                vm.RefreshFiatStatus();
                Pump(50);
                TextBlock? line = SettingsPart<TextBlock>(window, "Settings.FiatStatus");
                return line is { IsEffectivelyVisible: true } ? line.Text ?? string.Empty : "(not shown)";
            }

            // On the saved Direct route no rate is ever requested, and the line says what it needs. The rest runs on a proxy.
            string direct = Status();
            settings.ProxyAddress = "127.0.0.1:9050";
            vm.NetworkMode = 2; // the screen keeps the proxy when it saves below
            vm.ProxyAddress = "127.0.0.1:9050";
            string waiting = Status();
            rig.Body = "{}"; // an answer without a rate
            Run(rig.Feed.TickAsync(true, CancellationToken.None));
            string failedAsk = Status();

            // Another service picked on the screen and not saved leaves the line empty, since it describes the saved choice.
            vm.FiatProviderIndex = 0; // CoinGecko
            vm.SelectedFiatCurrency = vm.FiatCurrencyChoices.First(c => c.Code == "CAD");
            string pending = Status();
            Run(vm.SaveCommand.ExecuteAsync(null));
            rig.Body = FiatGeckoBody;
            rig.Advance(RateFeed.RetryMs * 2);
            Run(rig.Feed.TickAsync(true, CancellationToken.None));
            string fresh = Status();
            rig.Advance(3 * 60_000 + 5_000);
            string aged = Status();
            if (direct != "Needs Tor or a SOCKS proxy." || waiting != "No rate yet: one is requested while a Mainnet wallet is open" || failedAsk != "The latest request failed: no rate is shown until one succeeds"
                || pending != "(not shown)" || fresh != "Rate from CoinGecko, a moment ago" || aged != "Rate from CoinGecko, 3 min ago"
                || settings.FiatProvider != "coingecko")
            {
                failed.Add($"status line: direct '{direct}', waiting '{waiting}', failed '{failedAsk}', unsaved choice '{pending}', fresh '{fresh}', aged '{aged}'");
            }

            card.BringIntoView();
            Pump(300);
            Shoot(window, Path.Combine(outDir, "settings-price-rates-status.png"));
            AppTheme.Apply(AppTheme.Light);
            Settle();
            Shoot(window, Path.Combine(outDir, "settings-price-rates-status-light.png"));
            AppTheme.Apply(AppTheme.Dark);
            Settle();

            vm.FiatRatesEnabled = false;
            Run(vm.SaveCommand.ExecuteAsync(null));
            if (settings.FiatRatesEnabled || options.IsEffectivelyVisible)
            {
                failed.Add($"turned off: saved on={settings.FiatRatesEnabled}, options shown={options.IsEffectivelyVisible}");
            }

            // A damaged settings file never turns it on or names another host, because unknown values read as none.
            settings.FiatProvider = "https://example.org/price";
            settings.FiatCurrency = "JPY";
            settings.FiatRatesEnabled = true;
            settings.Save(Path.Combine(Path.GetTempPath(), "xrt-fiat-" + Guid.NewGuid().ToString("N") + ".json"));
            if (settings.FiatProvider.Length != 0 || settings.FiatCurrency.Length != 0)
            {
                failed.Add($"unknown values kept: '{settings.FiatProvider}', '{settings.FiatCurrency}'");
            }
        }
        finally
        {
            settings.ProxyAddress = savedProxy;
            settings.UseBuiltInTor = savedTor;
            AppTheme.Apply(AppTheme.Dark);
            window.Close();
        }

        Expect(failed.Count == 0,
            "Price rates card ok: off by default under Network and privacy, one service of three with a line on what each learns, missing currencies disabled, no save without a service, the sentence on who sees what, and saved with the rest.",
            "Price rates card: " + string.Join("; ", failed));
    }
}
