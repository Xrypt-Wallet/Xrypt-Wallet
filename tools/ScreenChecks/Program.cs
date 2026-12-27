using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Logging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>
/// Renders each screen headlessly with Skia and fixed sample data, writes one PNG per screen and runs the
/// screen checks. A binding error fails the run, so every view is also proven to load against its view model.
/// </summary>
internal static partial class Program
{
    private static readonly List<string> BindingErrors = new();

    /// <summary>The one clock of the sample data (Unix seconds), so no render shows the date or time it was made.</summary>
    internal const long SampleEpoch = 1_763_000_000;

    private static int Main(string[] args)
    {
        // Times render in UTC whatever the zone of the machine, so the renders do not depend on where they are made.
        Environment.SetEnvironmentVariable("TZ", "UTC");
        TimeZoneInfo.ClearCachedData();
        AppTheme.PreviewEnabled = false; // the theme preview would cover what the checks measure
        string outDir = Path.GetFullPath(args.Length > 0 ? args[0] : "ui-snapshots");
        Directory.CreateDirectory(outDir);

        // Every folder the app uses resolves under a throwaway HOME, so the real profile is left alone.
        string home = Directory.CreateTempSubdirectory("xrt-ui-").FullName;
        Environment.SetEnvironmentVariable("HOME", home);
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", Path.Combine(home, ".local", "share"));
        // The config folder is left uncreated on purpose, as on a fresh account or in a container. The data
        // folder has to land inside it anyway, and never in the working directory.
        string configRoot = Path.Combine(home, "config-not-created-yet");
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", configRoot);
        // This desktop name gives the checks a mimeapps list of their own, read before the shared one.
        Environment.SetEnvironmentVariable("XDG_CURRENT_DESKTOP", "XryptCheck");
        if (OperatingSystem.IsWindows())
        {
            // On Windows the shell supplies the profile folders, and these variables are ignored.
            AppServices.TestProfile.Root = home;
        }

        AppBuilder.Configure<WalletApp>()
            .UseSkia()
            .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
            .WithInterFont()
            .SetupWithoutStarting();
        Logger.Sink = new BindingErrorSink();

        // Several checks save settings, so the run stops here when any folder is outside the throwaway profile.
        string[] outside = AppServices.TestProfile.PathsOutside(home);
        if (outside.Length > 0)
        {
            Console.WriteLine($"FAIL: not inside the throwaway profile {home}: {string.Join(", ", outside)}");
            return 1;
        }

        // With no settings and no vault the profile counts as a new install, which starts on the built-in Tor.
        FreshProfileOnTor = AppServices.Instance.Settings.UseBuiltInTor && !AppServices.Instance.Settings.NeedsReview
                            && !File.Exists(AppServices.Instance.SettingsPath);

        var shots = new (string name, Func<ViewModelBase> screen, Action<Window>? arrange)[]
        {
            ("startup", Startup, null),
            ("startup-setup", StartupNeedsBackend, null),
            ("startup-installing", StartupInstalling, null),
            ("create-vault", CreateVault, null),
            ("create-vault-seed", CreateVaultWithSeed, w => ScrollToNamed(w, "Create.SeedWords", above: 150)),
            ("create-vault-duress", CreateVaultWithSeed, w => ScrollToEnd(w)),
            ("unlock", () => new UnlockViewModel(), null),
            // The pixel field lights up around the pointer, and the list row under it gets its spotlight.
            ("unlock-pointer", () => new UnlockViewModel(), w => w.MouseMove(new Point(860, 590))),
            ("wallet-history-pointer", Wallet, w => { SelectTab(w, 2); Settle(); w.MouseMove(new Point(520, 470)); }),
            ("wallet-receive", Wallet, w => SelectTab(w, 0)),
            ("wallet-receive-request", WalletRequest, w => SelectTab(w, 0)),
            ("wallet-receive-addresses", WalletRequest, w => { SelectTab(w, 0); ScrollToEnd(w); }),
            ("wallet-send", WalletSend, w => SelectTab(w, 1)),
            ("wallet-send-multi", WalletSendMulti, w => SelectTab(w, 1)),
            ("wallet-send-confirm", WalletSendConfirm, w => SelectTab(w, 1)),
            ("wallet-send-confirm-multi", WalletSendConfirmMulti, w => SelectTab(w, 1)),
            ("wallet-sent", WalletSent, w => SelectTab(w, 1)),
            ("wallet-send-error", WalletSendError, w => SelectTab(w, 1)),
            ("wallet-history", Wallet, w => SelectTab(w, 2)),
            ("wallet-history-details", WalletHistoryDetails, w => SelectTab(w, 2)),
            ("wallet-contacts", Wallet, w => SelectTab(w, 3)),
            ("wallet-contacts-edit", WalletContactEditor, w => SelectTab(w, 3)),
            ("wallet-tools", WalletTools, w => SelectTab(w, 4)),
            ("wallet-tools-proofs", WalletTools, w => { SelectTab(w, 4); Settle(); ScrollToEnd(w); }),
            ("wallet-manage", WalletManage, w => SelectTab(w, 0)),
            ("wallet-manage-backup", WalletManageSecrets, w => { SelectTab(w, 0); Settle(); ScrollToEnd(w); }),
            ("wallet-accounts", WalletAccounts, w => SelectTab(w, 0)),
            ("wallet-watch-only", WalletWatchOnly, w => SelectTab(w, 1)),
            ("add-wallet", AddWalletNew, null),
            ("add-wallet-seed", AddWalletNewWithSeed, w => ScrollTo(w, 240)),
            ("add-wallet-keys", AddWalletKeys, null),
            ("add-wallet-confirm", AddWalletConfirm, null),
            ("settings", () => new SettingsViewModel(), null),
            ("settings-about", () => new SettingsViewModel { Section = SettingsSection.Appearance }, w => ScrollToNamed(w, "Settings.AppVersion", above: 120)),
            ("settings-rpc-installed", () => SettingsAfterInstall(ok: true), null),
            ("settings-rpc-install-failed", () => SettingsAfterInstall(ok: false), null),
            ("wallet-coins", WalletCoins, w => SelectTab(w, 5)),
            ("wallet-tor-connecting", WalletTorConnecting, w => SelectTab(w, 0)),
            ("settings-tor", () => SettingsTor(TorState.Ready), w => ScrollToNamed(w, "Settings.TorPanel")),
            ("settings-tor-connecting", () => SettingsTor(TorState.Starting), w => ScrollToNamed(w, "Settings.TorPanel")),
            ("settings-tor-installing", SettingsTorInstalling, w => ScrollToNamed(w, "Settings.TorPanel", above: 120)),
            ("settings-tor-blocked", () => SettingsTor(TorState.Failed), w => ScrollToNamed(w, "Settings.TorPanel")),
            ("settings-tor-bridges", SettingsTorBridges, w => ScrollToNamed(w, "Settings.TorPanel", above: 40)),
            ("settings-tor-bridges-error", SettingsTorBridgesError, w => ScrollToNamed(w, "Settings.Bridges.Mode", above: 160)),
            ("startup-bridges", StartupBridges, w => ScrollToNamed(w, "Startup.Route", above: 40)),
            ("settings-enhanced-security", () => new SettingsViewModel { Section = SettingsSection.Security }, w => ScrollToNamed(w, "Settings.EnhancedCard", above: 40)),
            ("settings-sync", () => new SettingsViewModel { Section = SettingsSection.Security }, w => ScrollToNamed(w, "Settings.SyncPanel", above: 260)),
            ("settings-enhanced-confirm", () => new SettingsViewModel { EnhancedSecurity = true, Section = SettingsSection.Security }, ShowEnhancedConfirm),
            ("wallet-enhanced-security", Wallet, ShowEnhancedBorder),
            ("settings-browser-link", SettingsBrowserLink, w => ScrollToNamed(w, "Settings.CompanionCard", above: 40)),
            ("settings-appearance", () => new SettingsViewModel { Section = SettingsSection.Appearance }, w => ScrollToNamed(w, "Settings.AppearanceCard", above: 40)),
            ("unlock-payment-waiting", UnlockWithRequest, null),
            ("unlock-wait", UnlockWaiting, null),
            ("settings-gate-wait", GateWaiting, null),
            ("settings-wrong-passwords", () => new SettingsViewModel { Section = SettingsSection.Security }, w => ScrollToNamed(w, "Settings.LockoutCard", above: 40)),
            ("wallet-send-browser-request", () => WalletBrowserRequest('5'), w => SelectTab(w, 1)),
            ("wallet-send-request-wrong-network", () => WalletBrowserRequest('4'), w => SelectTab(w, 1)),
            ("wallet-send-confirm-request", WalletConfirmRequest, w => SelectTab(w, 1)),
            ("wallet-notice-integrity", Wallet, ShowIntegrityNotice),
            ("wallet-request-held", WalletSend, ShowHeldRequest),
            ("wallet-receive-ask", Wallet, ShowReceiveAsk),
        };

        // Shows one screen, arranges it, saves it as <file>.png and checks it. The name says which shot it is.
        void Shoot(string file, string name, Func<ViewModelBase> screen, Action<Window>? arrange)
        {
            var window = new MainWindow { DataContext = new MainWindowViewModel(screen()), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            if (arrange is not null)
            {
                arrange(window);
                Settle();
            }

            string path = Path.Combine(outDir, file + ".png");
            using (var frame = window.CaptureRenderedFrame())
            {
                frame!.Save(path, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
            }

            Console.WriteLine("wrote " + path);
            CheckAccessibleNames(file, window);
            CheckPasswordsStayPrivate(file, window);
            CheckEntrancesSettled(file, window);
            if (name is "wallet-receive" or "wallet-receive-request" && window.DataContext is MainWindowViewModel { Current: WalletViewModel wallet })
            {
                VerifyQr(path, wallet.ReceiveUri);
                CheckBalanceIsAnnounced(window, wallet.BalanceDisplay);
            }

            window.Close();
        }

        // A preview run renders only the shots named in XRYPT_SHOTS (comma separated, with the theme's suffix:
        // "-light", "-monero", "-dreamland", "-regal" or "-sinister") and skips the checks. It is for looking at one
        // screen while it is being changed.
        string? preview = Environment.GetEnvironmentVariable("XRYPT_SHOTS");
        if (!string.IsNullOrWhiteSpace(preview))
        {
            string[] wanted = preview.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                AppServices.Instance.Settings.Theme = theme; // Settings, Appearance shows the theme chosen
                string suffix = SuffixOf(theme);
                foreach ((string name, Func<ViewModelBase> screen, Action<Window>? arrange) in shots)
                {
                    if (wanted.Contains(name + suffix, StringComparer.Ordinal))
                    {
                        Shoot(name + suffix, name, screen, arrange);
                    }
                }
            }

            return 0;
        }

        foreach ((string name, Func<ViewModelBase> screen, Action<Window>? arrange) in shots)
        {
            Shoot(name, name, screen, arrange);
        }

        // The light theme repeats every screen with the same checks, including the QR decode on Receive.
        AppTheme.Apply(AppTheme.Light);
        foreach ((string name, Func<ViewModelBase> screen, Action<Window>? arrange) in shots)
        {
            Shoot(name + "-light", name, screen, arrange);
        }

        // The Monero, Dreamland, Regal and Sinister themes repeat the screens that show their looks best, with the same
        // checks (the QR decode on Receive included). Their colors are the dark or light theme's, swapped one for one,
        // and CheckContrast measures their text.
        string[] themeShots = ["startup", "unlock", "wallet-history", "wallet-receive", "wallet-send-confirm", "settings-appearance"];
        string savedTheme = AppServices.Instance.Settings.Theme;
        foreach (string theme in new[] { AppTheme.Monero, AppTheme.Dreamland, AppTheme.Regal, AppTheme.Sinister })
        {
            AppTheme.Apply(theme);
            AppServices.Instance.Settings.Theme = theme; // Settings, Appearance shows the theme chosen
            foreach ((string name, Func<ViewModelBase> screen, Action<Window>? arrange) in shots)
            {
                if (themeShots.Contains(name, StringComparer.Ordinal))
                {
                    Shoot(name + SuffixOf(theme), name, screen, arrange);
                }
            }
        }

        AppServices.Instance.Settings.Theme = savedTheme;

        AppTheme.Apply(AppTheme.Dark);

        // The screens above use the default slowdown. The checks below type wrong passwords freely, and the
        // checks that are about wrong passwords bring a guard and a clock of their own.
        AppServices.Instance.AttemptLimiter.ConfigureNowForTesting(Xrypt.Engine.Vault.Slowdown.Off, 0);

        // The screens above ran on the built-in Tor of a new install, and the first-run route is checked on it.
        // The checks after it expect a profile on Direct.
        CheckFirstRunRoute(outDir);
        AppServices.Instance.Settings.UseBuiltInTor = false;

        CheckHistoryRowSettles();
        CheckBrowserRequestLandsInSend();
        CheckMiningRewardRow();
        CheckSwitcherItemsAreNamed();
        CheckSwitcherKeysOpenTheList();
        CheckContactEditsReachSendForms();
        CheckHideAmountsEverywhere();
        CheckNoteDraftSurvivesRebuild();
        CheckManageOpensWithSecretsHidden();
        CheckAccountAddressTitles();
        CheckSameWalletIsRecognized();
        CheckAddWalletWhileTheNodeIsSlow();
        CheckSameSeedOnAnotherNetwork();
        CheckOverspendKeepsTheBalanceHidden();
        CheckTemporaryBackendsEnd();
        CheckMotion();
        CheckCoinControl();
        CheckShortcutsPickTabs();
        CheckSendNowTakesAClick();
        CheckNodeSwitchRoutes();
        CheckClickHold();
        CheckBackdropFollowsPointer();
        CheckPaintCosts();
        CheckSettingsScreen(outDir);
        CheckTorBridges(outDir);
        CheckTorStopWhileStartingStaysOff();
        CheckSettingsRestoreUpdatesVaultExists();
        CheckEnhancedBorder();
        CheckEnhancedStartShortfall();
        CheckEnhancedWaitsForRestart();
        CheckEnhancedOffTakesThePassword(outDir);
        CheckSettingsGate(outDir);
        CheckPrivacyDefaults();
        CheckAddressSwapsAreCaught(outDir);
        CheckHistoryBalanceColumn();
        CheckNewSeedPassphrase();
        CheckSyncEstimate();
        CheckKeepSyncHint(outDir);
        CheckKeepSyncProgressSwitch();
        CheckTheme();
        CheckVaultMemoryAndPorts();
        CheckWhatIsLeftInMemory();
        CheckUnlockLeftForSettings();
        CheckSeedCheckEndsWithItsScreen();
        CheckTypingGoesOnAfterARefusal();
        CheckSupplyChainAndSettings();
        CheckSessionAndBrowserLink();
        CheckWalletState();
        CheckFormsAndFocus();
        CheckSecretCopiesAndWalletStart();
        CheckWalletTabs(outDir);
        CheckSheetsAndForms(outDir);
        CheckFiatBalance(outDir);
        CheckBrowserLinkAndIntegrity();
        CheckSecretFieldsAndCallouts(outDir);
        CheckCoinChoice(outDir);
        CheckNodeFailover(outDir);
        CheckNodePins(outDir);
        CheckNodeTofu(outDir);
        CheckReview103UnitA();
        CheckSecureWallet(outDir);
        CheckRowsStylesAndContrast(outDir);
        CheckWrongPasswords();
        CheckVaultRecovery(outDir);
        CheckKeptCopies(outDir);
        CheckReview103Browser();
        CheckAutoDestroy(outDir);
        CheckReview103SendAndWallet(outDir);
        CheckReview104Logic();
        CheckReview104Ui(outDir);
        CheckReview105();
        CheckReview106();
        CheckReview108(outDir);
        CheckReview108Backup(outDir);
        CheckReview108Export(outDir);
        CheckNodePresets();
        CheckPlainHttpNoteScreens();
        CheckNodeProtection(outDir);
        CheckCompactHeader(outDir);
        CheckUpdateButton(outDir);
        CheckOfflineSigning(outDir);
        CheckReview110();
        CheckLostSettings();
        CheckReview112Settings(outDir);
        CheckReview112Screens(outDir);
        CheckReceiveAndHeight(outDir);
        CheckSetupFlows(outDir);
        CheckRestoreAndSleep();
        AppServices.Instance.Tor.ShowForPreview(TorState.Off);
        if (!OperatingSystem.IsWindows())
        {
            CheckDataFolderIsUnder(configRoot);
        }

        try { Directory.Delete(home, recursive: true); } catch { /* temp only */ }

        foreach (string f in Failures)
        {
            Console.WriteLine("FAIL: " + f);
        }

        if (Failures.Count > 0)
        {
            return 1;
        }

        if (BindingErrors.Count > 0)
        {
            Console.WriteLine($"FAIL: {BindingErrors.Count} binding error(s):");
            foreach (string e in BindingErrors.Distinct())
            {
                Console.WriteLine("  " + e);
            }

            return 1;
        }

        if (CheckedSecrets == 0)
        {
            Console.WriteLine("FAIL: no filled password box was rendered, so password privacy went unchecked.");
            return 1;
        }

        Console.WriteLine($"Privacy ok: {CheckedSecrets} filled password boxes, none readable through UI Automation.");
        Console.WriteLine("OK: all screens rendered with zero binding errors.");
        return 0;
    }

    private static readonly List<string> Failures = new();

    /// <summary>Checks that the data folder is absolute and sits under the config root, even when that root
    /// did not exist at startup.</summary>
    private static void CheckDataFolderIsUnder(string configRoot)
    {
        string data = AppServices.Instance.DataDirectory;
        if (Path.IsPathFullyQualified(data) && data.StartsWith(configRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal) && Directory.Exists(data))
        {
            Console.WriteLine("Data folder ok: it was created under a config root that did not exist at startup.");
        }
        else
        {
            Failures.Add($"Data folder is '{data}', expected a folder under '{configRoot}'");
        }
    }

    /// <summary>
    /// Checks that each item of the wallet switcher is announced by its wallet's name. A screen reader speaks that
    /// name and the Windows end-to-end test selects by it; an item without one would be announced as nothing.
    /// </summary>
    private static void CheckSwitcherItemsAreNamed()
    {
        WalletViewModel vm = Wallet();
        var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        ComboBox switcher = window.GetVisualDescendants().OfType<ComboBox>()
            .First(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == "Wallet.Switcher");
        switcher.IsDropDownOpen = true;
        Settle();
        string[] expected = vm.Profile.Wallets.Select(w => w.Name).ToArray();
        string[] announced = switcher.GetRealizedContainers()
            .Select(c => Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(c).GetName())
            .ToArray();
        switcher.IsDropDownOpen = false;
        window.Close();
        if (announced.SequenceEqual(expected))
        {
            Console.WriteLine($"Accessibility ok: the wallet switcher announces {string.Join(", ", announced)}.");
        }
        else
        {
            Failures.Add($"Wallet switcher items are announced as [{string.Join(", ", announced)}], expected [{string.Join(", ", expected)}]");
        }
    }

    /// <summary>
    /// Checks that a row stops showing "9/10" at its 10th confirmation.
    /// </summary>
    private static void CheckHistoryRowSettles()
    {
        WalletViewModel vm = WalletViewModel.ForPreview(new WalletCredentials { Network = MoneroNetwork.Stagenet });
        vm.SetHistory([new TransferEntry { TxId = SampleTxId(9), Type = "in", Amount = 1, Height = 1_000, Timestamp = 1 }]);
        vm.Height = 1_009;
        string before = vm.History[0].Subtitle;
        vm.Height = 1_010;
        string after = vm.History[0].Subtitle;
        if (before.Contains("9/10", StringComparison.Ordinal) && after.Contains("block 1,000", StringComparison.Ordinal))
        {
            Console.WriteLine("History ok: a row is redrawn as settled at its 10th confirmation.");
        }
        else
        {
            Failures.Add($"History row did not settle: at 9 conf '{before}', at 10 conf '{after}'");
        }
    }

    /// <summary>
    /// Checks that motion never leaves the UI transparent or out of place. An entrance starts hidden, moves and
    /// ends on its resting values; a screen change ends with the new screen opaque and in place and the old one hidden.
    /// </summary>
    private static void CheckMotion()
    {
        var shell = new MainWindowViewModel(new UnlockViewModel());
        var window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Pump(0);
        Control card = window.GetVisualDescendants().OfType<Control>().First(c => c.Name == "LoginCard");
        double first = card.Opacity;

        // The opacity is sampled about every 30 ms instead of once at a fixed moment, because a single sample can
        // land before the stagger or after the end on a faster or slower machine. One sample has to catch it midway.
        double middle = -1;
        bool moving = false;
        var sampled = System.Diagnostics.Stopwatch.StartNew();
        while (sampled.ElapsedMilliseconds < 1500 && !(middle is > 0.05 and < 0.99 && moving))
        {
            Pump(30);
            double now = card.Opacity;
            if (now is > 0.05 and < 0.99 && card.RenderTransform is Avalonia.Media.Transformation.TransformOperations { IsIdentity: false })
            {
                middle = now;
                moving = true;
            }
        }

        Pump(900);
        bool rested = card.Opacity == 1 && IsResting(card);
        if (first < 0.05 && middle is > 0.05 and < 0.99 && moving && rested)
        {
            Console.WriteLine($"Motion ok: entrance went {first:0.00} -> {middle:0.00} (moving) -> 1 at rest.");
        }
        else
        {
            Failures.Add($"Entrance: opacity {first:0.00} -> {middle:0.00} (moving={moving}) -> {card.Opacity:0.00}, at rest={rested}");
        }

        // A screen change must not flash the new screen in at full opacity, and must end at rest. The first value
        // is read after the layout pass that swaps the screens and before the render tick.
        var settings = new SettingsViewModel();
        shell.Current = settings;
        window.UpdateLayout();
        var presenters = window.GetVisualDescendants().OfType<TransitioningContentControl>().First()
            .GetVisualDescendants().OfType<Avalonia.Controls.Presenters.ContentPresenter>()
            .Where(p => p.Name is "PART_ContentPresenter" or "PART_ContentPresenter2").ToList();
        var to = presenters.First(p => ReferenceEquals(p.Content, settings));
        var from = presenters.First(p => !ReferenceEquals(p, to));
        double toFirst = to.Opacity;
        Pump(1000);
        if (toFirst < 0.05 && to.IsVisible && to.Opacity == 1 && IsResting(to) && !from.IsVisible)
        {
            Console.WriteLine($"Motion ok: screen change starts at {toFirst:0.00}, ends opaque and in place; old screen hidden.");
        }
        else
        {
            Failures.Add($"Screen change: new screen {toFirst:0.00} -> {to.Opacity:0.00} (at rest={IsResting(to)}, visible={to.IsVisible}), old visible={from.IsVisible}");
        }

        window.Close();
    }

    /// <summary>Checks that a masked text box keeps its text from other programs through UI Automation. Avalonia's
    /// TextBox exposes it by default, so any process in the session could read a password.</summary>
    private static void CheckPasswordsStayPrivate(string screen, Window window)
    {
        foreach (TextBox box in window.GetVisualDescendants().OfType<TextBox>().Where(b => b.PasswordChar != default && !string.IsNullOrEmpty(b.Text)))
        {
            var peer = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(box);
            string? exposed = peer.GetProvider<Avalonia.Automation.Provider.IValueProvider>()?.Value;
            if (!string.IsNullOrEmpty(exposed))
            {
                Failures.Add($"[{screen}] {Avalonia.Automation.AutomationProperties.GetAutomationId(box)} exposes its password through UI Automation");
            }
            else
            {
                CheckedSecrets++;
            }
        }
    }

    private static int CheckedSecrets;

    /// <summary>Checks that every element with an entrance comes to rest, opaque and untransformed, because a stuck
    /// entrance is a blank screen. Entrances still playing get up to 3 s; the longest one takes 1 s.</summary>
    private static void CheckEntrancesSettled(string screen, Window window)
    {
        List<Control> Unsettled() => window.GetVisualDescendants().OfType<Control>()
            .Where(c => Entrance.HasEntrance(c) && c.IsEffectivelyVisible && (c.Opacity < 1 || !IsResting(c)))
            .ToList();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        List<Control> unsettled = Unsettled();
        while (unsettled.Count > 0 && sw.ElapsedMilliseconds < 3000)
        {
            Pump(50);
            unsettled = Unsettled();
        }

        foreach (Control c in unsettled)
        {
            Failures.Add($"[{screen}] {c.GetType().Name}.{string.Join('.', c.Classes)} stuck at opacity {c.Opacity:0.000}, transform {c.RenderTransform}");
        }
    }

    private static bool IsResting(Visual v) =>
        v.RenderTransform is null or Avalonia.Media.Transformation.TransformOperations { IsIdentity: true };

    /// <summary>Runs the UI for <paramref name="milliseconds"/> of real time, since animations follow the clock.</summary>
    private static void Pump(int milliseconds)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        do
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Thread.Sleep(5);
        }
        while (sw.ElapsedMilliseconds < milliseconds);
        Dispatcher.UIThread.RunJobs();
    }

    /// <summary>
    /// Checks that every operable control has a real accessible name, which is what a screen reader speaks and
    /// what UI Automation finds. A button holding an icon and text with no AutomationProperties.Name would be
    /// announced as the type of its content.
    /// </summary>
    private static void CheckAccessibleNames(string screen, Window window)
    {
        var interactive = new HashSet<Avalonia.Automation.Peers.AutomationControlType>
        {
            Avalonia.Automation.Peers.AutomationControlType.Button,
            Avalonia.Automation.Peers.AutomationControlType.CheckBox,
            Avalonia.Automation.Peers.AutomationControlType.RadioButton,
            Avalonia.Automation.Peers.AutomationControlType.ComboBox,
            Avalonia.Automation.Peers.AutomationControlType.Edit,
            Avalonia.Automation.Peers.AutomationControlType.TabItem,
            Avalonia.Automation.Peers.AutomationControlType.Slider,
            Avalonia.Automation.Peers.AutomationControlType.Spinner,
        };
        var bad = new List<string>();

        void Walk(Avalonia.Automation.Peers.AutomationPeer peer)
        {
            // The arrow buttons of a scroll bar are framework parts that are never tabbed to.
            if (peer is Avalonia.Automation.Peers.ControlAutomationPeer { Owner: Avalonia.Controls.Primitives.ScrollBar })
            {
                return;
            }

            if (peer.IsControlElement() && interactive.Contains(peer.GetAutomationControlType()))
            {
                string name = peer.GetName().Trim();
                if (name.Length == 0 || name.StartsWith("Avalonia.", StringComparison.Ordinal) || name.StartsWith("Xrypt.", StringComparison.Ordinal))
                {
                    string id = peer.GetAutomationId() ?? "(no id)";
                    bad.Add($"{peer.GetAutomationControlType()} {id} is announced as \"{name}\"");
                }
            }

            foreach (Avalonia.Automation.Peers.AutomationPeer child in peer.GetChildren())
            {
                Walk(child);
            }
        }

        Walk(Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(window));
        foreach (string b in bad.Distinct())
        {
            Failures.Add($"[{screen}] {b}");
        }
    }

    /// <summary>
    /// Checks that the accessible name of the balance is the balance. It is drawn as two Runs, and a TextBlock
    /// made of Runs reports an empty name unless the view sets one.
    /// </summary>
    private static void CheckBalanceIsAnnounced(Window window, string expected)
    {
        Control? balance = window.GetVisualDescendants().OfType<Control>()
            .FirstOrDefault(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == "Wallet.Balance");
        string announced = balance is null
            ? "(not found)"
            : Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(balance).GetName();
        if (announced == expected && expected.Length > 0)
        {
            Console.WriteLine($"Accessibility ok: the balance is announced as \"{announced}\".");
        }
        else
        {
            Failures.Add($"The balance is announced as \"{announced}\", expected \"{expected}\"");
        }
    }

    /// <summary>
    /// Checks that a coinbase output (a solo or P2Pool payout, type "block" in wallet-rpc) shows as incoming money
    /// named as a mining reward, and stays confirming until its 60th block instead of its 10th.
    /// </summary>
    private static void CheckMiningRewardRow()
    {
        WalletViewModel vm = WalletViewModel.ForPreview(new WalletCredentials { Network = MoneroNetwork.Stagenet });
        vm.SetHistory([new TransferEntry { TxId = SampleTxId(10), Type = "block", Amount = 600_000_000_000, Height = 2_000, Timestamp = 1 }]);
        vm.Height = 2_059;
        HistoryRow confirming = vm.History[0];
        string atFiftyNine = confirming.Subtitle; // the row itself goes on with the height
        vm.Height = 2_060;
        HistoryRow settled = vm.History[0];
        bool ok = confirming.IsIncoming && !confirming.IsOutgoing
                  && confirming.Title == "Mining payout"
                  && confirming.AmountText == "+0.6 XMR"
                  && atFiftyNine.Contains("59/60", StringComparison.Ordinal)
                  && settled.Subtitle.Contains("block 2,000", StringComparison.Ordinal);
        if (ok)
        {
            Console.WriteLine("History ok: a mining reward is incoming and confirms over 60 blocks.");
        }
        else
        {
            Failures.Add($"Mining reward row wrong: '{confirming.Title}' '{confirming.AmountText}' incoming={confirming.IsIncoming} " +
                         $"at 59 conf '{atFiftyNine}', at 60 conf '{settled.Subtitle}'");
        }
    }

    /// <summary>
    /// Decodes the rendered Receive screen with zbar and requires the exact URI of the address on screen. A code
    /// that disagreed with the visible address would send funds elsewhere.
    /// </summary>
    private static void VerifyQr(string png, string expected)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("zbarimg", ["--raw", "-q", png])
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            };
            using var p = System.Diagnostics.Process.Start(psi)!;
            string decoded = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit();
            if (decoded == expected)
            {
                Console.WriteLine("QR ok: the code decodes to the URI of the address on screen, character for character.");
            }
            else
            {
                Failures.Add($"QR decoded to '{decoded}', expected '{expected}'");
            }
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Console.WriteLine("WARN: zbarimg is not installed, so the QR code was not decoded.");
        }
    }

    /// <summary>Every theme a check or a preview can render, Dark first.</summary>
    private static readonly string[] AllThemes =
        [AppTheme.Dark, AppTheme.Light, AppTheme.Monero, AppTheme.Dreamland, AppTheme.Regal, AppTheme.Sinister];

    /// <summary>Returns the suffix a theme's shot names carry ("-light", "-monero", ...); none for Dark.</summary>
    private static string SuffixOf(string theme) => theme == AppTheme.Dark ? string.Empty : "-" + theme.ToLowerInvariant();

    /// <summary>Lets layout, bindings and entrance animations finish before a capture. The longest entrance, the
    /// last fade of the startup screen, takes 1 s.</summary>
    private static void Settle()
    {
        for (int i = 0; i < 20; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Thread.Sleep(60);
        }

        Dispatcher.UIThread.RunJobs();
        AvaloniaHeadlessPlatform.ForceRenderTimerTick();
    }

    private static void SelectTab(Window w, int index)
    {
        // Only the wallet's own tabs. The sections of the Manage sheet are chosen through ManageSection.
        foreach (TabControl tabs in w.GetVisualDescendants().OfType<TabControl>()
                     .Where(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) != "Manage.Sections"))
        {
            tabs.SelectedIndex = index;
        }
    }

    private static void ScrollTo(Window w, double y)
    {
        foreach (ScrollViewer sv in w.GetVisualDescendants().OfType<ScrollViewer>())
        {
            sv.Offset = new Vector(0, y);
        }
    }

    private static void ScrollToEnd(Window w)
    {
        foreach (ScrollViewer sv in w.GetVisualDescendants().OfType<ScrollViewer>())
        {
            sv.Offset = new Vector(0, sv.Extent.Height);
        }
    }

    // Sample data below is fixed and belongs to no real wallet.

    private static string SampleAddress(char prefix, int seed)
    {
        const string b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        var rng = new Random((seed * 7919) + 104729);
        return prefix + new string(Enumerable.Range(0, 94).Select(_ => b58[rng.Next(b58.Length)]).ToArray());
    }

    private static string SampleTxId(int seed)
    {
        var rng = new Random((seed * 6007) + 50021);
        return string.Concat(Enumerable.Range(0, 32).Select(_ => rng.Next(256).ToString("x2")));
    }

    private static ViewModelBase Startup() => new StartupViewModel(preview: true)
    {
        Status = "Reaching your node…",
        Detail = "Monero 'Fluorine Fermi' (v0.18.3.1)",
        Checking = true,
    };

    private static StartupViewModel StartupNeedsBackend()
    {
        var vm = new StartupViewModel(preview: true)
        {
            Status = "monero-wallet-rpc is required.",
            Checking = false,
            CanContinue = true,
            NeedsBackend = true,
        };
        vm.Route.TorInstalled = false; // as on a new install, whatever tor is on PATH here
        return vm;
    }

    private static ViewModelBase StartupInstalling()
    {
        StartupViewModel vm = StartupNeedsBackend();
        vm.Setup.Installing = true;
        vm.Setup.ProgressKnown = true;
        vm.Setup.Progress = 45;
        vm.Setup.StageText = "Fetching the official Monero CLI… 41.2 of 91.6 MB";
        return vm;
    }

    private static ViewModelBase SettingsAfterInstall(bool ok)
    {
        var vm = new SettingsViewModel();
        vm.Setup.Succeeded = ok;
        vm.Setup.ResultText = ok
            ? "monero-wallet-rpc 0.18.5.1 is installed. The binaryFate signature and the checksum of the download were verified, and it ran on this system."
            : "The download does not match the checksum Monero signed, so it was discarded and nothing was installed. Try again later, or download and verify monero-wallet-rpc by hand.";
        return vm;
    }

    private static ViewModelBase CreateVault()
    {
        var vm = new CreateWalletViewModel();
        vm.Route.TorInstalled = false; // as on a new install, whatever tor is on PATH here
        vm.MainPassword.Set("granite-otter-lantern-41");
        vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
        return vm;
    }

    private static ViewModelBase CreateVaultWithSeed()
    {
        var vm = new CreateWalletViewModel();
        vm.Route.TorInstalled = false;
        string[] words = ("sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars " +
                          "hydrogen vowels nabbing oyster pyramid duke vulture lukewarm tunnel " +
                          "efficient luggage gearbox glass tunnel").Split(' ');
        for (int i = 0; i < words.Length; i++)
        {
            vm.RealSeedWords.Add(new SeedWord(i + 1, words[i]));
        }

        vm.RealMnemonic = string.Join(' ', words); // as a generation sets it; the backup file is written from it
        vm.RealSeedGenerated = true;
        vm.RealVerified = true;
        vm.MainPassword.Set("granite-otter-lantern-41");
        vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
        vm.EnableDuress = true;
        return vm;
    }

    /// <summary>Builds a vault profile with three wallets, the first one on screen, and two contacts.</summary>
    private static WalletProfile SampleProfile()
    {
        var everyday = new WalletCredentials
        {
            Name = "Daily",
            Network = MoneroNetwork.Stagenet,
            RestoreHeight = 1_580_000,
            DaemonAddress = "http://127.0.0.1:38081",
            Labels = { ["0/1"] = "Lena (design work)", ["0/2"] = "Market stall" },
            AccountLabels = { [1] = "Studio" },
            TxNotes = { [SampleTxId(2)] = "Rent, March", [SampleTxId(3)] = "Invoice 2031-052" },
        };
        var savings = new WalletCredentials { Name = "Reserve", Network = MoneroNetwork.Stagenet, Kind = WalletKind.Keys, Address = SampleAddress('5', 21) };
        var donations = new WalletCredentials { Name = "Tips (watch)", Network = MoneroNetwork.Stagenet, Kind = WalletKind.ViewOnly, Address = SampleAddress('5', 22) };
        return new WalletProfile
        {
            Wallets = { everyday, savings, donations },
            Contacts =
            {
                // Fixed ids, because the avatar tint follows the id: random ones fell close together now and then, and the
                // two avatars came out the same color. These two sit half the color wheel apart (hues 30 and 209).
                new Contact { Id = "0000000000000104", Name = "Juno's Prints", Address = SampleAddress('5', 31), Note = "Print orders" },
                new Contact { Id = "0000000000000105", Name = "Mira", Address = SampleAddress('7', 32) },
            },
            ActiveWalletId = everyday.Id,
        };
    }

    private static WalletViewModel Wallet() => Fill(ProfileViewModel.ForPreview(SampleProfile()).Start());

    /// <summary>Builds the Coins tab with four coins, the freelance one frozen and kept apart.</summary>
    private static WalletViewModel WalletCoins()
    {
        WalletViewModel vm = Wallet();
        string frozen = SampleKeyImage(41);
        vm.FreezeForPreview(frozen);
        vm.Balance = 4.483017420331m;            // wallet-rpc leaves frozen coins out of the balance
        vm.UnlockedBalance = 3.371017420331m;
        vm.SetCoins(SampleCoins(frozen));
        return vm;
    }

    private static List<OwnedOutput> SampleCoins(string frozenKeyImage) =>
    [
        new OwnedOutput
        {
            Amount = 8_000_000_000_000, KeyImage = frozenKeyImage, TxHash = SampleTxId(3), BlockHeight = 1_711_902, Unlocked = true,
            SubaddrIndex = new SubaddressIndex { Major = 0, Minor = 1 },
        },
        new OwnedOutput { Amount = 3_371_017_420_331, KeyImage = SampleKeyImage(42), TxHash = SampleTxId(2), BlockHeight = 1_712_380, Unlocked = true },
        new OwnedOutput { Amount = 612_000_000_000, KeyImage = SampleKeyImage(43), TxHash = SampleTxId(5), BlockHeight = 1_712_371, Unlocked = false },
        new OwnedOutput
        {
            Amount = 500_000_000_000, KeyImage = SampleKeyImage(44), TxHash = SampleTxId(1), BlockHeight = 0, Unlocked = false,
            SubaddrIndex = new SubaddressIndex { Major = 0, Minor = 2 },
        },
    ];

    private static string SampleKeyImage(int seed) => SampleTxId(1000 + seed);

    /// <summary>Builds a wallet that reaches its node through the built-in Tor while Tor reconnects.</summary>
    private static WalletViewModel WalletTorConnecting()
    {
        WalletViewModel vm = Wallet();
        vm.ShowRouteForPreview("Tor", torUp: false);
        vm.IsSynced = false;
        vm.DaemonHeight = 0;
        vm.SyncProgress = 0;
        vm.SyncText = "Reaching the node…";
        return vm;
    }

    /// <summary>Builds Settings with the built-in Tor chosen, in the given state.</summary>
    private static ViewModelBase SettingsTor(TorState state)
    {
        (int pct, string detail) = state switch
        {
            TorState.Starting => (45, "Loading relay descriptors"),
            TorState.Failed => (0, "Your firewall or security software is blocking tor from connecting. Allow \"C:\\ProgramData\\Xrypt\\tor\\v15.0.24\\tor.exe\" to make outgoing connections, then start Tor again."),
            _ => (100, ""),
        };
        AppServices.Instance.Tor.ShowForPreview(state, pct, detail, state == TorState.Ready ? "127.0.0.1:61442" : "");
        var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
        vm.TorBinaryHint = @"Detected Tor path: C:\ProgramData\Xrypt\tor\v15.0.24\tor.exe";
        if (state == TorState.Ready)
        {
            vm.TorTestOk = true;
            vm.TorTestResult = "OK: Tor version 9.9.9.13 (git-3c575400909efe65) (C:\\ProgramData\\Xrypt\\tor\\v15.0.24\\tor.exe)";
        }

        return vm;
    }

    private static ViewModelBase SettingsTorInstalling()
    {
        AppServices.Instance.Tor.ShowForPreview(TorState.Off);
        var vm = new SettingsViewModel { NetworkMode = 1, Section = SettingsSection.Network };
        vm.TorSetup.Installing = true;
        vm.TorSetup.ProgressKnown = true;
        vm.TorSetup.Progress = 62;
        vm.TorSetup.StageText = "Fetching the Tor Expert Bundle… 12.4 of 20.1 MB";
        return vm;
    }

    /// <summary>Fills a wallet screen with sample state; no backend stands behind it.</summary>
    private static WalletViewModel Fill(WalletViewModel vm)
    {
        vm.IsReady = true;
        vm.Balance = 12.483017420331m;
        vm.UnlockedBalance = 11.983017420331m;
        vm.PrimaryAddress = SampleAddress('5', 7);
        vm.ReceiveAddress = vm.PrimaryAddress;
        vm.Addresses.Add(new AddressRow(0, 0, vm.PrimaryAddress, "", used: true) { IsShown = true });
        vm.Addresses.Add(new AddressRow(0, 1, SampleAddress('7', 8), "Lena (design work)", used: true));
        vm.Addresses.Add(new AddressRow(0, 2, SampleAddress('7', 9), "Market stall", used: false));
        vm.Addresses.Add(new AddressRow(0, 3, SampleAddress('7', 10), "", used: false));
        vm.Height = 1_712_404;
        vm.DaemonHeight = 1_712_404;
        vm.IsSynced = true;
        vm.SyncProgress = 100;
        vm.SyncText = "Synced · block 1,712,404";

        long now = SampleEpoch;
        var history = new[]
        {
            new TransferEntry { TxId = SampleTxId(1), Type = "pool", Amount = 500_000_000_000, Fee = 0, Height = 0, Timestamp = (ulong)(now - 300) },
            new TransferEntry
            {
                TxId = SampleTxId(2), Type = "out", Amount = 1_250_000_000_000, Fee = 30_660_000, Height = 1_712_380, Timestamp = (ulong)(now - 4_000),
                Destinations = [new TransferDestination { Address = SampleAddress('5', 31), Amount = 1_250_000_000_000 }],
            },
            new TransferEntry { TxId = SampleTxId(5), Type = "block", Amount = 612_000_000_000, Fee = 0, Height = 1_712_371, Timestamp = (ulong)(now - 4_100) },
            new TransferEntry
            {
                TxId = SampleTxId(3), Type = "in", Amount = 8_000_000_000_000, Fee = 0, Height = 1_711_902, Timestamp = (ulong)(now - 90_000),
                SubaddrIndex = new SubaddressIndex { Major = 0, Minor = 1 },
            },
            // The amount is chosen so that the running balance of the History ledger, with Sent counted, equals the balance above.
            new TransferEntry { TxId = SampleTxId(4), Type = "in", Amount = 5_121_048_080_331, Fee = 0, Height = 1_709_115, Timestamp = (ulong)(now - 400_000) },
        };
        vm.SetHistory(history);
        vm.ShowRouteForPreview("Tor");
        return vm;
    }

    private static ViewModelBase WalletRequest()
    {
        WalletViewModel vm = Wallet();
        vm.RequestAmountText = "0.35";
        vm.RequestDescription = "Invoice 2031-053";
        return vm;
    }

    private static ViewModelBase WalletSendMulti()
    {
        WalletViewModel vm = Wallet();
        vm.SendAddress = "monero:" + SampleAddress('5', 31) + "?tx_amount=0.2&recipient_name=Bob%27s%20Books&tx_description=Order%201043";
        var second = new RecipientRow(2, vm.Profile) { AmountText = "0.05" };
        second.Contact = vm.Profile.Contacts[1];
        vm.ExtraRecipients.Add(second);
        return vm;
    }

    private static ViewModelBase WalletSendConfirmMulti()
    {
        WalletViewModel vm = Wallet();
        vm.ConfirmLines.Add(new ConfirmLine("Juno's Prints", SampleAddress('5', 31), "0.2 XMR"));
        vm.ConfirmLines.Add(new ConfirmLine("Mira", SampleAddress('7', 32), "0.05 XMR"));
        vm.ConfirmHasSeveral = true;
        vm.ConfirmFromText = "From Daily";
        vm.SendSummary = "Default priority · 2 recipients · built and signed, not broadcast yet";
        vm.ConfirmAmountText = "0.25 XMR";
        vm.SendFeeText = "0.00004312 XMR";
        vm.SendTotalText = "0.25004312 XMR";
        vm.ShowSendConfirm = true;
        vm.ConfirmHeld = false; // the state a moment after it opens
        return vm;
    }

    private static ViewModelBase WalletHistoryDetails()
    {
        WalletViewModel vm = Wallet();
        HistoryRow row = vm.History[1];
        vm.ToggleRowCommand.Execute(row);
        return vm;
    }

    private static ViewModelBase WalletContactEditor()
    {
        WalletViewModel vm = Wallet();
        vm.NewContactCommand.Execute(null);
        vm.ContactName = "Otto";
        vm.ContactAddress = SampleAddress('5', 33);
        vm.ContactNote = "Shares the internet bill";
        return vm;
    }

    private static ViewModelBase WalletTools()
    {
        WalletViewModel vm = Wallet();
        vm.VerifyTxId = SampleTxId(2);
        vm.VerifyTxKey = SampleTxId(12);
        vm.VerifyAddress = SampleAddress('5', 31);
        vm.VerifyOk = true;
        vm.VerifyResult = "Confirmed: that address received 1.25 XMR, 24 confirmations.";
        vm.SignMessage = "I control this wallet. 2030-03-14";
        vm.Signature = "SigV2" + SampleTxId(13)[..60];
        vm.SignNotice = "Signed with your main address. Share the message, the address and this signature together.";
        vm.ReserveAmountText = "10";
        vm.ReserveMessage = "For the lease, April";
        vm.ReserveProof = "ReserveProofV2" + SampleTxId(14) + SampleTxId(15) + SampleTxId(16);
        vm.ReserveNotice = "Proves 10 XMR or more. Share it along with your main address and the message.";
        return vm;
    }

    private static ViewModelBase WalletManage()
    {
        WalletViewModel vm = Wallet();
        vm.OpenManageCommand.Execute(null);
        return vm;
    }

    private static ViewModelBase WalletManageSecrets()
    {
        WalletViewModel vm = Wallet();
        vm.OpenManageCommand.Execute(null);
        vm.ManageSection = 2; // backup and keys, set first because leaving a section hides the secrets
        vm.RevealedMnemonic = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                              "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";
        vm.RevealedViewKey = SampleTxId(17);
        vm.RevealedSpendKey = SampleTxId(18);
        vm.SecretsShown = true;
        vm.RemoveConfirmName = "Daily";
        vm.RemovePassword.Set("granite-otter-lantern-41");
        return vm;
    }

    private static ViewModelBase WalletAccounts()
    {
        WalletViewModel vm = Wallet();
        vm.Accounts[0].BalanceText = "12.483017420331 XMR";
        vm.Accounts.Add(new AccountChoice(1, "Studio") { BalanceText = "3.2 XMR" });
        return vm;
    }

    private static ViewModelBase WalletWatchOnly()
    {
        WalletProfile profile = SampleProfile();
        profile.ActiveWalletId = profile.Wallets[2].Id;
        return Fill(ProfileViewModel.ForPreview(profile).Start());
    }

    private static AddWalletViewModel AddWalletNew() => new(ProfileViewModel.ForPreview(SampleProfile()));

    private static ViewModelBase AddWalletNewWithSeed()
    {
        AddWalletViewModel vm = AddWalletNew();
        string[] words = ("sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars " +
                          "hydrogen vowels nabbing oyster pyramid duke vulture lukewarm tunnel " +
                          "efficient luggage gearbox glass tunnel").Split(' ');
        for (int i = 0; i < words.Length; i++)
        {
            vm.SeedWords.Add(new SeedWord(i + 1, words[i]));
        }

        vm.SeedGenerated = true;
        return vm;
    }

    private static ViewModelBase AddWalletKeys()
    {
        AddWalletViewModel vm = AddWalletNew();
        vm.Mode = 3;
        vm.Name = "Stall (watch)";
        vm.ImportAddress = SampleAddress('5', 41);
        vm.ImportViewKey = SampleTxId(19);
        return vm;
    }

    private static ViewModelBase AddWalletConfirm()
    {
        AddWalletViewModel vm = AddWalletNew();
        vm.Mode = 1;
        vm.ImportMnemonic = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels";
        vm.ConfirmAddress = SampleAddress('5', 42);
        vm.ShowConfirm = true;
        return vm;
    }

    private static ViewModelBase WalletSend()
    {
        WalletViewModel vm = Wallet();
        vm.SendAddress = SampleAddress('5', 11);
        vm.SendAmountText = "0,25";
        return vm;
    }

    private static ViewModelBase WalletSent()
    {
        WalletViewModel vm = Wallet();
        vm.SendResult = "0.25 XMR sent";
        vm.SendResultDetail = "Network fee 0.00003066 XMR. Confirmation takes about 2 minutes; " +
                              "your change can be spent again after 10 confirmations (about 20 minutes).";
        vm.SendOutcome = SendOutcome.Sent;
        return vm;
    }

    private static ViewModelBase WalletSendError()
    {
        WalletViewModel vm = Wallet();
        vm.SendAddress = SampleAddress('5', 11);
        vm.SendAmountText = "40";
        vm.SendResult = "Amount exceeds your spendable balance (11.983017420331 XMR). Funds received in the " +
                        "last 10 blocks are still locked.";
        return vm;
    }

    private static ViewModelBase WalletSendConfirm()
    {
        WalletViewModel vm = Wallet();
        vm.SendAddress = SampleAddress('5', 11);
        vm.SendAmountText = "0.25";
        vm.ConfirmSendAddress = vm.SendAddress;
        vm.ConfirmFromText = "From Daily";
        vm.SendSummary = "Low priority · built and signed, not broadcast yet";
        vm.ConfirmAmountText = "0.25 XMR";
        vm.SendFeeText = "0.00003066 XMR";
        vm.SendTotalText = "0.25003066 XMR";
        vm.ShowSendConfirm = true;
        vm.ConfirmHeld = false; // the state a moment after it opens
        return vm;
    }

    private sealed class BindingErrorSink : ILogSink
    {
        public bool IsEnabled(LogEventLevel level, string area) =>
            level >= LogEventLevel.Warning && area == LogArea.Binding;

        public void Log(LogEventLevel level, string area, object? source, string messageTemplate) =>
            BindingErrors.Add($"[{area}] {messageTemplate} ({source?.GetType().Name})");

        public void Log(LogEventLevel level, string area, object? source, string messageTemplate, params object?[] propertyValues) =>
            BindingErrors.Add($"[{area}] {Format(messageTemplate, propertyValues)} ({source?.GetType().Name})");

        private static string Format(string template, object?[] values)
        {
            int i = 0;
            return System.Text.RegularExpressions.Regex.Replace(template, @"\{[^}]+\}", _ => i < values.Length ? values[i++]?.ToString() ?? "null" : "?");
        }
    }
}
