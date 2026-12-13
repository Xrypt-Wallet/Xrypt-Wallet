using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.VisualTree;
using System.Text;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Live = Avalonia.Automation.AutomationLiveSetting;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the forms, focus, live regions and layout of the create, add, wallet and Manage screens.</summary>
internal static partial class Program
{
    private static void CheckFormsAndFocus()
    {
        CheckDuressPasswordIsConfirmed();
        CheckWipeSentenceMatchesTheTrigger();
        CheckSeedsHiddenWhileVerifying();
        CheckGenerateErrorScrollsIntoView();
        CheckLiveRegions();
        CheckAddressNoticeReplacesAllowance();
        CheckManageNoticeScrollsIntoView();
        CheckSheetTabCycle();
        CheckLightCloseAndFocus();
        CheckHistoryAmountIsReadable();
        CheckRequestAmountIsReadBack();
        CheckAddressRowNames();
        CheckNewSubaddressIsAnnounced();
        CheckInstallButtonIsInView();
        CheckWalletBarFitsAtMinWidth();
    }

    private static Window ShowContent(Control content, double width = 1080, double height = 760)
    {
        var window = new Window { Content = content, Width = width, Height = height };
        window.Show();
        Settle();
        return window;
    }

    /// <summary>Returns whether any part of <paramref name="control"/> lies in the visible area of the scroll viewer.</summary>
    private static bool InView(Control control, ScrollViewer viewer)
    {
        if (!control.IsEffectivelyVisible || control.TransformToVisual(viewer) is not { } m)
        {
            return false;
        }

        Rect box = new Rect(control.Bounds.Size).TransformToAABB(m);
        return box.Intersects(new Rect(viewer.Bounds.Size));
    }

    private static Live LiveOf(Visual root, string automationId) =>
        FindIn<Control>(root, automationId) is { } c ? Avalonia.Automation.AutomationProperties.GetLiveSetting(c) : Live.Off;

    private static T? FindIn<T>(Visual root, string automationId) where T : Control =>
        root.GetVisualDescendants().OfType<T>()
            .FirstOrDefault(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == automationId);

    /// <summary>Checks that the duress password is typed twice like the vault password, compared the way the vault derives
    /// its key (either Unicode form matches), so a typo is caught before anything else is asked.</summary>
    private static void CheckDuressPasswordIsConfirmed()
    {
        const string Main = "granite-otter-lantern-41";
        string duress = "Duress-M\u1EADt-kh\u1EA9u-r\u1EA5t-d\u00E0i-77";
        var form = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9", EnableDuress = true };
        form.MainPassword.Set(Main);
        form.MainPasswordConfirm.Set(Main);
        form.DuressPassword.Set(duress);
        form.DuressPasswordConfirm.Set(duress + "x");
        Run(form.CreateCommand.ExecuteAsync(null), seconds: 30);
        bool mismatchCaught = form.Error == "The two duress passwords are different.";
        string mismatchError = form.Error;

        form.DuressPasswordConfirm.Set(duress);
        Run(form.CreateCommand.ExecuteAsync(null), seconds: 30);
        bool sameAccepted = form.Error == "Create the seed first.";

        string decomposed = duress.Normalize(NormalizationForm.FormD);
        form.DuressPasswordConfirm.Set(decomposed);
        Run(form.CreateCommand.ExecuteAsync(null), seconds: 30);
        bool formsMatch = decomposed != duress && form.Error == "Create the seed first.";

        // The form places the second field beside the first.
        Window window = ShowContent(new CreateWalletView { DataContext = new CreateWalletViewModel { EnableDuress = true } });
        bool fieldShown = FindIn<Control>(window, "Create.DuressPasswordConfirm") is { IsEffectivelyVisible: true };
        window.Close();

        Expect(mismatchCaught && sameAccepted && formsMatch && fieldShown,
            "Duress confirm ok: the duress password is typed twice, a mismatch is refused, and either Unicode form of the same password is accepted.",
            $"Duress confirm: mismatch caught={mismatchCaught} ('{mismatchError}'), same accepted={sameAccepted}, forms match={formsMatch}, field shown={fieldShown} ('{form.Error}')");
    }

    /// <summary>Checks that the sentence under "Wipe the real wallet" names what fires the wipe, which is unlocking or
    /// changing the password of the duress profile. A node change does not.</summary>
    private static void CheckWipeSentenceMatchesTheTrigger()
    {
        var vm = new CreateWalletViewModel { EnableDuress = true };
        Window window = ShowContent(new CreateWalletView { DataContext = vm });
        try
        {
            CheckBox wipe = FindIn<CheckBox>(window, "Create.WipeOnDuress")!;
            string sentence = string.Join(" ", ((Panel)wipe.GetVisualParent()!).Children.OfType<TextBlock>().Select(t => t.Text));
            vm.WipeRealOnDuress = true;
            Settle();
            bool bound = wipe.IsChecked == true;
            bool matches = sentence.Contains("(to unlock, or to change its password)", StringComparison.Ordinal)
                && !sentence.Contains("node", StringComparison.OrdinalIgnoreCase);
            Expect(matches && bound,
                "Wipe sentence ok: the sentence names unlocking and a duress password change, and says nothing about a node.",
                $"Wipe sentence: matches={matches}, still bound={bound} ('{sentence}')");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that the seed words (the decoy's too) are off screen while "Check your backup" is open, so they are
    /// typed from paper instead of read around the sheet; the fields of the sheet and the form under it still take focus.</summary>
    private static void CheckSeedsHiddenWhileVerifying()
    {
        var create = (CreateWalletViewModel)CreateVaultWithSeed();
        create.DuressMnemonic = "decoy words for the check";
        create.DuressSeedGenerated = true;
        create.RealVerified = false;
        Window window = ShowContent(new CreateWalletView { DataContext = create });
        bool createOk;
        string createState;
        try
        {
            Control seedPanel = window.GetVisualDescendants().OfType<StackPanel>().First(p => p.Name == "SeedPanel");
            Control decoy = FindIn<TextBlock>(window, "Create.DecoySeed")!.GetVisualParent<Border>()!;
            bool shownBefore = seedPanel.IsVisible && decoy.IsVisible;
            create.ShowVerifyOverlay = true;
            Settle();
            bool hidden = !seedPanel.IsVisible && !decoy.IsVisible;
            bool reachable = FindIn<TextBox>(window, "Verify.Input1") is { Focusable: true, IsEffectivelyVisible: true }
                && FindIn<Control>(window, "Create.Password") is { Focusable: true, IsEffectivelyVisible: true };
            create.ShowVerifyOverlay = false;
            Settle();
            bool shownAfter = seedPanel.IsVisible && decoy.IsVisible;
            createOk = shownBefore && hidden && reachable && shownAfter;
            createState = $"create: shown before={shownBefore}, hidden={hidden}, reachable={reachable}, shown after={shownAfter}";
        }
        finally
        {
            window.Close();
        }

        var add = (AddWalletViewModel)AddWalletNewWithSeed();
        window = ShowContent(new AddWalletView { DataContext = add });
        bool addOk;
        string addState;
        try
        {
            Control words = FindIn<ItemsControl>(window, "AddWallet.SeedWords")!;
            bool shownBefore = words.IsEffectivelyVisible;
            add.ShowVerifyOverlay = true;
            Settle();
            bool hidden = !words.IsEffectivelyVisible;
            bool reachable = FindIn<TextBox>(window, "AddWallet.Verify.Input1") is { Focusable: true, IsEffectivelyVisible: true };
            add.ShowVerifyOverlay = false;
            Settle();
            bool shownAfter = words.IsEffectivelyVisible;
            addOk = shownBefore && hidden && reachable && shownAfter;
            addState = $"add: shown before={shownBefore}, hidden={hidden}, reachable={reachable}, shown after={shownAfter}";
        }
        finally
        {
            window.Close();
        }

        Expect(createOk && addOk,
            "Backup check ok: the seed words, the decoy's included, are hidden while the check is open and return after it.",
            $"Backup check: {createState}; {addState}");
    }

    /// <summary>Checks that a seed that could not be generated is reported in the single error callout at the end of the
    /// form and brought into view. While a seed is generated the button says so beside it, and not while the vault is
    /// created.</summary>
    private static void CheckGenerateErrorScrollsIntoView()
    {
        var create = new CreateWalletViewModel();
        Window window = ShowContent(new CreateWalletView { DataContext = create }, height: 560);
        bool createOk;
        string createState;
        try
        {
            ScrollViewer viewer = window.GetVisualDescendants().OfType<ScrollViewer>().First();
            viewer.Offset = new Vector(0, 0);
            Settle();
            Control callout = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "CreateErrorCallout");
            bool belowFold = !InView(FindIn<Button>(window, "Create.Submit")!, viewer); // the end of the form is out of view
            create.Error = "The seed could not be created: backend";
            Settle();
            bool shown = FindIn<TextBlock>(window, "Create.Error")?.Text == create.Error && InView(callout, viewer);
            create.Busy = true;
            Settle();
            bool quietWhileBusy = FindIn<TextBlock>(window, "Create.GeneratingSeed") is { IsVisible: false }
                && FindIn<TextBlock>(window, "Create.GeneratingDecoy") is { IsVisible: false };
            createOk = belowFold && shown && quietWhileBusy;
            createState = $"create: below fold={belowFold}, error in view={shown}, no caption while only busy={quietWhileBusy}";
        }
        finally
        {
            window.Close();
        }

        var add = AddWalletNew();
        window = ShowContent(new AddWalletView { DataContext = add }, height: 420);
        bool addOk;
        string addState;
        try
        {
            ScrollViewer viewer = window.GetVisualDescendants().OfType<ScrollViewer>().First();
            viewer.Offset = new Vector(0, 0);
            Settle();
            Control callout = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "AddWalletErrorCallout");
            bool belowFold = !InView(FindIn<Button>(window, "AddWallet.Submit")!, viewer); // the end of the form is out of view
            add.Error = "The seed could not be created: backend";
            Settle();
            bool shown = FindIn<TextBlock>(window, "AddWallet.Error")?.Text == add.Error && InView(callout, viewer);
            add.Busy = true;
            Settle();
            bool quietWhileBusy = FindIn<TextBlock>(window, "AddWallet.Generating") is { IsVisible: false };
            addOk = belowFold && shown && quietWhileBusy;
            addState = $"add: below fold={belowFold}, error in view={shown}, no caption while only busy={quietWhileBusy}";
        }
        finally
        {
            window.Close();
        }

        Expect(createOk && addOk,
            "Generate ok: a failed seed generation is brought into view, and the Generating caption shows only while a seed is made.",
            $"Generate: {createState}; {addState}");
    }

    /// <summary>Checks the live regions. A wrong password, a form error, the requests of the browser and a warning are
    /// read out at once; an ordinary notice, a sent payment and the toast politely. The click-only buttons beside the
    /// requests stay out of the tab order.</summary>
    private static void CheckLiveRegions()
    {
        var failed = new List<string>();
        void Is(Live expected, Live actual, string what)
        {
            if (actual != expected)
            {
                failed.Add($"{what}={actual}");
            }
        }

        WalletViewModel wallet = Wallet();
        var shell = new MainWindowViewModel(wallet);
        Window window = new MainWindow { DataContext = shell, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            foreach (string ask in new[] { "Shell.PairAskText", "Shell.ReceiveAskText", "Shell.HeldRequestText" })
            {
                Is(Live.Assertive, LiveOf(window, ask), ask);
            }

            shell.ShowNotice("Something the app noticed.", warning: false);
            Settle();
            Is(Live.Polite, LiveOf(window, "Shell.NoticeText"), "plain notice");
            shell.DismissNoticeCommand.Execute(null);
            shell.ShowNotice(MainWindowViewModel.ClipboardSwapNotice, warning: true);
            Settle();
            Is(Live.Assertive, LiveOf(window, "Shell.NoticeText"), "warning notice");
            if (FindIn<Button>(window, "Shell.DismissNotice") is null)
            {
                failed.Add("the notice has no dismiss button");
            }

            foreach (string clickOnly in new[] { "Shell.AllowExtension", "Shell.AllowReceive", "Shell.OpenHeldRequest" })
            {
                if (FindIn<Button>(window, clickOnly) is not { Focusable: false, IsTabStop: false })
                {
                    failed.Add(clickOnly + " takes focus");
                }
            }

            SelectTab(window, 1);
            Settle();
            wallet.SendResult = "1.25 XMR sent";
            wallet.SendResultDetail = "Fee 0.0001 XMR";
            wallet.SendOutcome = SendOutcome.Sent;
            Settle();
            Is(Live.Polite, LiveOf(window, "Send.Result"), "sent");
            Is(Live.Polite, LiveOf(window, "Send.ResultDetail"), "sent detail");
            wallet.SendOutcome = SendOutcome.NeedsCheck;
            Settle();
            Is(Live.Assertive, LiveOf(window, "Send.Result"), "needs a check");
            Is(Live.Assertive, LiveOf(window, "Send.ResultDetail"), "needs a check detail");
            wallet.SendOutcome = SendOutcome.Failed;
            Settle();
            Is(Live.Assertive, LiveOf(window, "Send.Result"), "not sent");
            TextBlock? toast = window.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Name == "ToastText");
            Is(Live.Polite, toast is null ? Live.Off : Avalonia.Automation.AutomationProperties.GetLiveSetting(toast), "toast");
        }
        finally
        {
            window.Close();
        }

        (Control view, string id, Live expected)[] views =
        [
            (new UnlockView { DataContext = new UnlockViewModel() }, "Unlock.Error", Live.Assertive),
            (new SettingsGateView { DataContext = new SettingsGateViewModel(Path.Combine(Path.GetTempPath(), "no-vault-here.dat")) }, "SettingsGate.Error", Live.Assertive),
            (new CreateWalletView { DataContext = new CreateWalletViewModel { Error = "x" } }, "Create.Error", Live.Assertive),
            (new AddWalletView { DataContext = AddWalletNew() }, "AddWallet.Error", Live.Assertive),
            (new SettingsView { DataContext = new SettingsViewModel() }, "Settings.SavedMessage", Live.Polite),
        ];
        foreach ((Control view, string id, Live expected) in views)
        {
            Window w = ShowContent(view);
            Is(expected, LiveOf(w, id), id);
            w.Close();
        }

        Expect(failed.Count == 0,
            "Live regions ok: errors, browser requests and warnings are read out at once, and notices, sent payments and the toast politely.",
            "Live regions: " + string.Join(", ", failed));
    }

    /// <summary>Checks that the address given to the browser is announced at once, replacing the "Allowed" notice it
    /// answers and any later "Allowed" waiting behind it, so the start and end to compare are on screen when the
    /// extension shows them. Only a warning keeps the slot, with the address next, and a plain notice waits behind it.
    /// While others wait, the notice gives their number.</summary>
    private static void CheckAddressNoticeReplacesAllowance()
    {
        const string Allowed = "Allowed. Request the address again in your browser on shop.example within 2 minutes.";
        const string Allowed2 = "Allowed. Request the address again in your browser on other.example within 2 minutes.";
        string first = "New address given to your browser for shop.example: 8AbCdEfG..wXyZ1234. The extension should show the same start and end.";
        string second = "New address given to your browser for other.example: 8HiJkLmN..pQrS5678. The extension should show the same start and end.";
        void Announce(MainWindowViewModel s, string text) => s.ShowNotice(text, warning: false, session: true, supersedable: true, supersedes: true);

        var shell = new MainWindowViewModel(new UnlockViewModel());
        shell.ShowNotice(Allowed, warning: false, session: true, supersedable: true);
        Announce(shell, first);
        bool replaced = shell.Notice == first && shell.HasNotice && shell.NoticesWaitingText.Length == 0;

        // For the second request of a session, its "Allowed" waits behind the first address and its address replaces both.
        shell.ShowNotice(Allowed2, warning: false, session: true, supersedable: true);
        bool allowedWaits = shell.NoticesWaitingText == "1 other notice";
        Announce(shell, second);
        bool secondShown = shell.Notice == second && shell.NoticesWaitingText.Length == 0;
        shell.DismissNoticeCommand.Execute(null);
        bool nothingStale = !shell.HasNotice;

        // A warning on screen keeps the slot, the address comes next and the "Allowed" is gone.
        var warned = new MainWindowViewModel(new UnlockViewModel());
        warned.ShowNotice(MainWindowViewModel.ClipboardSwapNotice, warning: true);
        warned.ShowNotice(Allowed, warning: false, session: true, supersedable: true);
        Announce(warned, first);
        bool warningKept = warned.Notice == MainWindowViewModel.ClipboardSwapNotice && warned.NoticesWaitingText == "1 other notice";
        Window window = new MainWindow { DataContext = warned, Width = 1080, Height = 760 };
        window.Show();
        Settle();
        bool captionShown = FindIn<TextBlock>(window, "Shell.NoticesWaiting") is { IsEffectivelyVisible: true, Text: "1 other notice" }
            && FindIn<Button>(window, "Shell.DismissNotice") is { IsEffectivelyVisible: true };
        warned.DismissNoticeCommand.Execute(null);
        Settle();
        bool addressNext = warned.Notice == first && warned.NoticesWaitingText.Length == 0
            && FindIn<TextBlock>(window, "Shell.NoticesWaiting") is { IsVisible: false };
        window.Close();

        // A plain notice on screen waits behind the address.
        var plain = new MainWindowViewModel(new UnlockViewModel());
        const string Other = "Return to the wallet the request was meant for (close Settings or any other screen), then open it.";
        plain.ShowNotice(Other, warning: false, session: true);
        Announce(plain, first);
        bool plainWaits = plain.Notice == first && plain.NoticesWaitingText == "1 other notice";
        plain.DismissNoticeCommand.Execute(null);
        plainWaits &= plain.Notice == Other;

        Expect(replaced && allowedWaits && secondShown && nothingStale && warningKept && captionShown && addressNext && plainWaits,
            "Browser address notice ok: the address replaces \"Allowed\" at once, for the second request as well, waits only behind a warning, and the bar gives the number of waiting notices.",
            $"Browser address notice: replaced={replaced}, allowed waits={allowedWaits}, second shown={secondShown}, nothing stale={nothingStale}, warning kept={warningKept}, caption={captionShown}, address next={addressNext}, plain waits={plainWaits}");
    }

    /// <summary>Checks that in a short window the Manage sheet scrolls and its single notice, under the header, is brought
    /// into view each time it is said, including the same notice twice for a second wrong password.</summary>
    private static void CheckManageNoticeScrollsIntoView()
    {
        // Backup and keys with the seed and keys shown is the tallest section of the sheet.
        var vm = (WalletViewModel)WalletManageSecrets();
        Window window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 560 };
        window.Show();
        Settle();
        try
        {
            ScrollViewer viewer = FindIn<Border>(window, "Manage")!.GetVisualDescendants().OfType<ScrollViewer>().First();
            viewer.MaxHeight = 300; // the sectioned sheet fits the smallest window, so a shorter view is needed to scroll
            Settle();
            Control callout = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "ManageNoticeCallout");
            void ToBottom()
            {
                viewer.Offset = new Vector(0, viewer.Extent.Height);
                Settle();
            }

            ToBottom();
            Run(vm.RevealSecretsCommand.ExecuteAsync(null)); // with no password typed, the notice says so
            Settle();
            bool firstInView = vm.ManageNotice.Length > 0 && InView(callout, viewer);
            ToBottom();
            bool scrolledAway = !InView(callout, viewer);
            Run(vm.RevealSecretsCommand.ExecuteAsync(null)); // the same notice a second time
            Settle();
            bool againInView = InView(callout, viewer);
            Expect(firstInView && scrolledAway && againInView,
                "Manage notice ok: the notice is brought into view when it is said, and again when the same one is said twice.",
                $"Manage notice: first in view={firstInView}, scrolled away={scrolledAway}, again in view={againInView} ('{vm.ManageNotice}')");
        }
        finally
        {
            window.Close();
        }
    }

    private static IInputElement? Focused(TopLevel top) => top.FocusManager?.GetFocusedElement();

    private static bool Within(IInputElement? focused, Visual container) =>
        focused is Visual v && (ReferenceEquals(v, container) || v.GetVisualAncestors().Contains(container));

    /// <summary>Checks that while the send review or the Manage sheet is open, Tab and Shift+Tab cycle through the controls
    /// of that sheet, never onto the screen under the scrim or onto Send now, and that Manage takes the focus as it opens.
    /// Show password on the unlock and Settings screens is reached by Tab, and a click on it leaves the typing in the
    /// password box.</summary>
    private static void CheckSheetTabCycle()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 1;
        vm.ConfirmSendAddress = SampleAddress('5', 21);
        vm.ConfirmAmountText = "1.5 XMR";
        vm.ConfirmHeld = false;
        Window window = ShowWallet(vm);
        try
        {
            vm.ShowSendConfirm = true; // opened with the wallet on screen, the way Review opens it
            Settle();
            if (FindIn<Control>(window, "SendConfirm.Heading") is not { IsFocused: true })
            {
                failed.Add($"the review opened without the focus on its heading (on {(Focused(window) as Control)?.GetType().Name ?? "nothing"})");
            }

            Visual confirm = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "ConfirmSheet");
            Button send = FindIn<Button>(window, "SendConfirm.Send")!;
            for (int i = 0; i < 20; i++)
            {
                RawInputModifiers mods = i < 10 ? RawInputModifiers.None : RawInputModifiers.Shift;
                window.KeyPressQwerty(PhysicalKey.Tab, mods);
                window.KeyReleaseQwerty(PhysicalKey.Tab, mods);
                Settle();
                IInputElement? now = Focused(window);
                if (!Within(now, confirm) || send.IsFocused)
                {
                    failed.Add($"review: Tab {i + 1} focused {(now as Control)?.GetType().Name ?? "nothing"} {(now is Control c ? Avalonia.Automation.AutomationProperties.GetAutomationId(c) : string.Empty)}");
                    break;
                }
            }

            Press(window, PhysicalKey.Escape);
            if (vm.ShowSendConfirm)
            {
                failed.Add("Esc did not cancel the review");
            }

            vm.OpenManageCommand.Execute(null);
            Settle();
            Visual manage = window.GetVisualDescendants().OfType<Xrypt.App.Views.Wallet.ManageSheet>().First();
            if (FindIn<Button>(window, "Manage.Close") is not { IsFocused: true })
            {
                failed.Add($"Manage opened with the focus on {(Focused(window) as Control)?.GetType().Name ?? "nothing"}");
            }

            for (int i = 0; i < 20; i++)
            {
                RawInputModifiers mods = i < 10 ? RawInputModifiers.None : RawInputModifiers.Shift;
                window.KeyPressQwerty(PhysicalKey.Tab, mods);
                window.KeyReleaseQwerty(PhysicalKey.Tab, mods);
                Settle();
                if (!Within(Focused(window), manage))
                {
                    failed.Add($"Manage: Tab {i + 1} left the sheet");
                    break;
                }
            }
        }
        finally
        {
            window.Close();
        }

        foreach ((Control view, string prefix) in new (Control, string)[]
                 {
                     (new UnlockView { DataContext = new UnlockViewModel() }, "Unlock"),
                     (new SettingsGateView { DataContext = new SettingsGateViewModel(Path.Combine(Path.GetTempPath(), "no-vault-here.dat")) }, "SettingsGate"),
                 })
        {
            Window w = ShowContent(view);
            try
            {
                TextBox box = FindIn<TextBox>(w, prefix + ".Password")!;
                var reveal = FindIn<Xrypt.App.Controls.RevealButton>(w, prefix + ".Reveal")!;
                box.Focus();
                Settle();
                Press(w, PhysicalKey.Tab);
                if (!reveal.IsFocused)
                {
                    failed.Add($"{prefix}: Tab from the password went to {(Focused(w) as Control)?.GetType().Name ?? "nothing"}");
                }

                box.Focus();
                Settle();
                Point center = reveal.TranslatePoint(new Point(reveal.Bounds.Width / 2, reveal.Bounds.Height / 2), w) ?? default;
                w.MouseMove(center, RawInputModifiers.None);
                w.MouseDown(center, MouseButton.Left, RawInputModifiers.None);
                w.MouseUp(center, MouseButton.Left, RawInputModifiers.None);
                Settle();
                bool revealed = box.RevealPassword;
                if (!box.IsFocused || !revealed)
                {
                    failed.Add($"{prefix}: after a click, password focused={box.IsFocused}, shown={revealed}");
                }
            }
            finally
            {
                w.Close();
            }
        }

        Expect(failed.Count == 0,
            "Sheet focus ok: the send review takes the focus on its heading and Tab cycles inside it and Manage without reaching Send now, Manage takes the focus, and Tab reaches Show password while a click leaves the typing in the box.",
            "Sheet focus: " + string.Join("; ", failed));
    }

    /// <summary>Lets render frames pass, which a brush transition runs on, until <paramref name="done"/> holds or a few seconds go by.</summary>
    private static bool Ticked(Func<bool> done)
    {
        for (int i = 0; i < 4 && !done(); i++)
        {
            Settle();
        }

        return done();
    }

    private static bool HasColor(IBrush? brush, string color) => brush is ISolidColorBrush b && b.Color == Color.Parse(color);

    /// <summary>Checks that the close X turns white on its red hover so it stands out from the red, and that in the light
    /// theme the field being typed in and the password capsule get an opaque blue edge. The focus glow of the dark
    /// theme is unchanged.</summary>
    private static void CheckLightCloseAndFocus()
    {
        var failed = new List<string>();
        try
        {
            AppTheme.Apply(AppTheme.Light);
            var window = new MainWindow { DataContext = new MainWindowViewModel(new UnlockViewModel()), Width = 1080, Height = 760 };
            window.Show();
            Settle();
            try
            {
                Button close = FindIn<Button>(window, "Shell.Close")!;
                Avalonia.Controls.Shapes.Line[] lines = close.GetVisualDescendants().OfType<Avalonia.Controls.Shapes.Line>().ToArray();
                Point center = close.TranslatePoint(new Point(close.Bounds.Width / 2, close.Bounds.Height / 2), window) ?? default;
                window.MouseMove(center, RawInputModifiers.None);
                Settle();
                if (lines.Length != 2 || !lines.All(l => HasColor(l.Stroke, "#FFFFFF")))
                {
                    failed.Add($"X on hover: {string.Join(" ", lines.Select(l => (l.Stroke as ISolidColorBrush)?.Color.ToString()))}");
                }

                window.MouseMove(new Point(500, 400), RawInputModifiers.None);
                Settle();
                if (lines.Any(l => HasColor(l.Stroke, "#FFFFFF")))
                {
                    failed.Add("X stays white after the pointer leaves");
                }

                Control password = FindIn<Control>(window, "Unlock.Password")!;
                password.Focus();
                Border capsule = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "LoginCard");
                if (!Ticked(() => HasColor(capsule.BorderBrush, "#1767C2")))
                {
                    failed.Add($"light capsule edge {(capsule.BorderBrush as ISolidColorBrush)?.Color}");
                }
            }
            finally
            {
                window.Close();
            }

            foreach ((string theme, string edge, string ring) in new[]
                     {
                         (AppTheme.Light, "#1767C2", "0 0 0 2 #1767C2"),
                         (AppTheme.Dark, "#CC6EF3FF", "0 0 28 -10 #A66EF3FF"), // the edge at 80% ion
                     })
            {
                AppTheme.Apply(theme);
                Window w = ShowContent(new CreateWalletView { DataContext = new CreateWalletViewModel() });
                try
                {
                    TextBox field = FindIn<TextBox>(w, "Create.Daemon")!;
                    Border frame = field.GetVisualDescendants().OfType<Border>().First(b => b.Name == "PART_BorderElement");
                    frame.Transitions = null; // jump to the end state, since the 0.2 s fade runs on render frames and those are uneven headless
                    field.Focus();
                    BoxShadows want = BoxShadows.Parse(ring);
                    if (!Ticked(() => HasColor(frame.BorderBrush, edge) && frame.BoxShadow == want))
                    {
                        failed.Add($"{theme} field: focused={field.IsFocused}, edge {(frame.BorderBrush as ISolidColorBrush)?.Color}, ring {frame.BoxShadow}");
                    }
                }
                finally
                {
                    w.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Close and focus ok: the X is white on its red hover, and in the light theme a focused field has an opaque blue edge, with dark unchanged.",
            "Close and focus: " + string.Join("; ", failed));
    }

    private static bool Trimmed(TextBlock text) => text.TextLayout.TextLines.Any(l => l.HasCollapsed);

    /// <summary>Checks that an amount with twelve decimals fits the 136 px Incoming or Outgoing cell of the ledger, without
    /// the unit as in the Balance column, and that the details repeat it in full with the unit. The texts of the 2 XMR
    /// row used elsewhere keep their unit.</summary>
    private static void CheckHistoryAmountIsReadable()
    {
        static Xrypt.Engine.Rpc.TransferEntry T(string type, decimal xmr, ulong height) => new()
        {
            TxId = SampleTxId((int)height),
            Type = type,
            Amount = Xrypt.Engine.Rpc.MoneroRpcClient.XmrToAtomic(xmr),
            Fee = Xrypt.Engine.Rpc.MoneroRpcClient.XmrToAtomic(0.0001m),
            Height = height,
            Timestamp = 1_700_000_000,
        };

        string minus = ((char)0x2212).ToString();
        var big = T("out", 10.123456789012m, 120);
        var row = new HistoryRow(big, 200, hideAmounts: false);
        bool texts = row.AmountText == minus + "10.123456789012 XMR" && row.LedgerOutgoingText == minus + "10.123456789012"
                     && row.LedgerIncomingText.Length == 0 && row.IncomingText.Length == 0
                     && new HistoryRow(T("out", 2m, 121), 200, hideAmounts: false).OutgoingText.Contains("2 XMR", StringComparison.Ordinal)
                     && new HistoryRow(T("in", 3m, 122), 200, hideAmounts: false).LedgerIncomingText == "+3";
        var hidden = new HistoryRow(big, 200, hideAmounts: true);
        bool masked = hidden.LedgerOutgoingText == hidden.AmountText && !hidden.LedgerOutgoingText.Any(char.IsDigit);

        WalletViewModel vm = Wallet();
        vm.HistoryDetailed = true; // the ledger, set in Settings under Appearance
        vm.SetHistory([big]);
        Window window = ShowWallet(vm);
        bool cellFits;
        bool details;
        string state;
        try
        {
            SelectTab(window, 2);
            Settle();
            TextBlock cell = FindIn<TextBlock>(window, "History.Outgoing")!;
            cellFits = cell.Text == row.LedgerOutgoingText && !Trimmed(cell);
            vm.ToggleRowCommand.Execute(vm.History[0]);
            Settle();
            TextBlock? amount = FindIn<TextBlock>(window, "History.Amount");
            details = amount is { IsEffectivelyVisible: true } && amount.Text == row.AmountText && !Trimmed(amount);
            state = $"cell '{cell.Text}' trimmed={Trimmed(cell)}, details '{amount?.Text}'";
        }
        finally
        {
            window.Close();
        }

        Expect(texts && masked && cellFits && details,
            "History amounts ok: twelve decimals fit the ledger cell without the unit, and the details show the full amount with it.",
            $"History amounts: texts={texts}, masked={masked}, cell fits={cellFits}, details={details} ({state})");
    }

    /// <summary>Checks that the amount of a request is read back under its field as on Send, so "1,000" is seen to ask for
    /// 1 XMR; that zero is rejected as an amount; and that the caption under the code names what the link carries.</summary>
    private static void CheckRequestAmountIsReadBack()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        void Amount(string text, Func<bool> ok, string what)
        {
            vm.RequestAmountText = text;
            if (!ok())
            {
                failed.Add($"{what}: amount={vm.RequestAmount}, preview='{vm.RequestAmountPreview}', error={vm.RequestAmountPreviewIsError}");
            }
        }

        Amount("1,000", () => vm.RequestAmount == 1m && vm.RequestAmountPreview.Contains("= 1 XMR", StringComparison.Ordinal)
            && vm.RequestAmountPreview.Contains("decimal point", StringComparison.Ordinal) && !vm.RequestAmountPreviewIsError, "1,000");
        Amount("0.25", () => vm.RequestAmount == 0.25m && vm.RequestAmountPreview == "= 0.25 XMR" && !vm.RequestAmountPreviewIsError, "0.25");
        Amount("nope", () => vm.RequestAmount is null && vm.RequestAmountPreview.Length > 0 && vm.RequestAmountPreviewIsError, "nope");
        Amount("0", () => vm.RequestAmount is null && vm.RequestAmountPreviewIsError && !vm.RequestAmountPreview.StartsWith('='), "0");
        Amount("0.0", () => vm.RequestAmount is null && vm.RequestAmountPreviewIsError && !vm.RequestAmountPreview.StartsWith('='), "0.0");
        Amount("", () => vm.RequestAmountPreview.Length == 0 && !vm.RequestAmountPreviewIsError, "empty");

        vm.RequestDescription = "Rent";
        if (!vm.HasRequest || vm.RequestContents != "Carries the description")
        {
            failed.Add($"description only: '{vm.RequestContents}'");
        }

        vm.RequestDescription = string.Empty;
        vm.RequestAmountText = "0.35";
        if (vm.RequestContents != "Carries the amount")
        {
            failed.Add($"amount only: '{vm.RequestContents}'");
        }

        vm.RequestDescription = "Invoice 2031-053";
        if (vm.RequestContents != "Carries the amount and description")
        {
            failed.Add($"both: '{vm.RequestContents}'");
        }

        vm.RequestAmountText = "1,000";
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 0);
            Settle();
            TextBlock? preview = FindIn<TextBlock>(window, "Receive.AmountPreview");
            Control field = FindIn<Control>(window, "Receive.RequestAmount")!;
            int lines = ((Panel)field.GetVisualParent()!.GetVisualParent()!).Children.OfType<TextBlock>().Count(t => t.IsVisible);
            if (preview is not { IsEffectivelyVisible: true } || preview.Text != vm.RequestAmountPreview || lines != 1)
            {
                failed.Add($"on screen: preview '{preview?.Text}', lines under the field={lines}");
            }

            if (FindIn<TextBlock>(window, "Receive.RequestContents")?.Text != "Carries the amount and description")
            {
                failed.Add("the caption under the code");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Request amount ok: the amount is read back under the field (1,000 is 1 XMR), zero and nonsense are refused, and the caption says what the link holds.",
            "Request amount: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the Show QR code and Edit label buttons of each address row are named after that address, so a
    /// screen reader tells the rows apart, and that a label is spoken with its number, so rows sharing a label still differ.</summary>
    private static void CheckAddressRowNames()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 0);
            Settle();
            string[] Names(string id) => window.GetVisualDescendants().OfType<Button>()
                .Where(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == id)
                .Select(b => Avalonia.Automation.AutomationProperties.GetName(b) ?? string.Empty).ToArray();
            string[] titles = ["Main address", "Lena (design work), subaddress 1", "Market stall, subaddress 2", "Subaddress #3"];
            string[] show = Names("Receive.ShowAddress"), edit = Names("Receive.EditLabel");
            bool named = show.SequenceEqual(titles.Select(t => "Show the QR code of " + t))
                         && edit.SequenceEqual(titles.Select(t => "Change the label of " + t));

            vm.Addresses[3].Label = "Lena (design work)"; // two rows share one label
            Settle();
            string[] again = Names("Receive.ShowAddress").Concat(Names("Receive.EditLabel")).ToArray();
            bool distinct = again.Length == 8 && again.Distinct().Count() == 8
                            && again.Contains("Show the QR code of Lena (design work), subaddress 3");
            Expect(named && distinct,
                "Address row names ok: Show QR code and Edit label carry the name of their address and stay distinct when labels repeat.",
                $"Address row names: named={named}, distinct={distinct} ({string.Join(" | ", show.Concat(edit))})");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that a new subaddress is announced and its row, appended out of view at the end of the list, is
    /// brought into view, while showing the QR code of an existing address does neither. One the vault could not record is
    /// reported in the card at the top instead, with no toast and no scroll.</summary>
    private static void CheckNewSubaddressIsAnnounced()
    {
        WalletViewModel vm = Wallet();
        var toasts = new List<string>();
        vm.ToastRequested += (text, _) => toasts.Add(text);
        Window window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 560 };
        window.Show();
        Settle();
        try
        {
            SelectTab(window, 0);
            Settle();
            ItemsControl list = FindIn<ItemsControl>(window, "Receive.Addresses")!;
            ScrollViewer viewer = list.GetVisualAncestors().OfType<ScrollViewer>().First();
            viewer.Offset = new Vector(0, 0);
            Settle();
            AddressRow last = vm.Addresses[^1];
            Control row = list.ContainerFromItem(last)!;
            bool outOfView = !InView(row, viewer);

            // When the vault did not record it, the warning at the top remains the thing to read.
            vm.AddressCreated(last.Address, "the disk is full");
            Settle();
            bool unsavedQuiet = toasts.Count == 0 && viewer.Offset.Y == 0 && vm.ReceiveNotice.Contains("disk is full", StringComparison.Ordinal);

            vm.ReceiveNotice = string.Empty;
            vm.AddressCreated(last.Address, null);
            Settle();
            bool announced = toasts.SequenceEqual(["A new subaddress is added."]) && vm.ReceiveAddress == last.Address && InView(row, viewer);

            viewer.Offset = new Vector(0, 0);
            Settle();
            vm.ShowAddressCommand.Execute(vm.Addresses[0]);
            Settle();
            bool showQuiet = toasts.Count == 1 && viewer.Offset.Y == 0 && vm.ReceiveAddress == vm.Addresses[0].Address;

            Expect(outOfView && unsavedQuiet && announced && showQuiet,
                "New subaddress ok: it is announced and scrolled into view, while a shown QR code or a subaddress the vault could not record does neither.",
                $"New subaddress: out of view first={outOfView}, unsaved quiet={unsavedQuiet}, announced={announced}, show quiet={showQuiet} ({string.Join(" | ", toasts)})");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks the first start without monero-wallet-rpc. At the default window size Download &amp; install is in
    /// the first view, below the captions before it (the recommended way and how it would connect). The mark is smaller
    /// on that screen alone.</summary>
    private static void CheckInstallButtonIsInView()
    {
        var failed = new List<string>();
        var window = new MainWindow { DataContext = new MainWindowViewModel(StartupNeedsBackend()), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        try
        {
            ScrollViewer viewer = window.GetVisualDescendants().OfType<StartupView>().First().GetVisualDescendants().OfType<ScrollViewer>().First();
            Button install = FindIn<Button>(window, "WalletRpc.Install")!;
            Rect box = new Rect(install.Bounds.Size).TransformToAABB(install.TransformToVisual(viewer)!.Value);
            if (!install.IsEffectivelyVisible || box.Top < 0 || box.Bottom > viewer.Bounds.Height)
            {
                failed.Add($"Download & install at {box.Top:F0}-{box.Bottom:F0} in a {viewer.Bounds.Height:F0} px view");
            }

            var panel = (Panel)install.GetVisualParent()!.GetVisualParent()!;
            int buttonRow = panel.Children.IndexOf((Control)install.GetVisualParent()!);
            // The recommended way is a help note (its summary visible, the full text behind its "i"), the route a caption.
            int captions = panel.Children.Take(buttonRow)
                .Count(c => c is TextBlock { Text.Length: > 0 } || c is Xrypt.App.Controls.HelpNote { Summary.Length: > 0, Detail.Length: > 0 });
            if (captions != 2)
            {
                failed.Add($"{captions} captions before the button");
            }

            if (window.GetVisualDescendants().OfType<Grid>().FirstOrDefault(g => g.Name == "Hero")?.Bounds.Height != 88)
            {
                failed.Add("the mark is not the smaller one");
            }
        }
        finally
        {
            window.Close();
        }

        window = new MainWindow { DataContext = new MainWindowViewModel(Startup()), Width = 1080, Height = 760 };
        window.Show();
        Settle();
        double? hero = window.GetVisualDescendants().OfType<Grid>().FirstOrDefault(g => g.Name == "Hero")?.Bounds.Height;
        window.Close();
        if (hero != 170)
        {
            failed.Add($"the usual start's mark is {hero} px high");
        }

        Expect(failed.Count == 0,
            "First start ok: Download & install is in the first view at 1080x760 after its captions, and the usual start keeps its mark.",
            "First start: " + string.Join("; ", failed));
    }

    /// <summary>Checks that at the narrowest window (900 px) a watch-only mainnet wallet with a 40-character name keeps
    /// Refresh, Lock and both badges inside the window, the switcher taking what the bar has left and trimming the name.</summary>
    private static void CheckWalletBarFitsAtMinWidth()
    {
        var failed = new List<string>();
        foreach (string name in new[] { "Cold storage watch for the shop, 2024-26", "Shop" })
        {
            var watch = new WalletCredentials
            {
                Name = name,
                Network = MoneroNetwork.Mainnet,
                Kind = WalletKind.ViewOnly,
                Address = SampleAddress('4', 60),
            };
            var profile = new WalletProfile { Wallets = { watch }, ActiveWalletId = watch.Id };
            WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
            Window window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = 760 };
            window.Show();
            Settle();
            try
            {
                foreach (string id in new[] { "Wallet.Lock", "Wallet.Refresh", "Wallet.WatchOnlyBadge", "Wallet.MainnetBadge" })
                {
                    Control c = FindIn<Control>(window, id)!;
                    Rect box = new Rect(c.Bounds.Size).TransformToAABB(c.TransformToVisual(window)!.Value);
                    if (!c.IsEffectivelyVisible || box.Right > window.Bounds.Width)
                    {
                        failed.Add($"{name.Length} chars: {id} ends at {box.Right:F0} of {window.Bounds.Width:F0}");
                    }
                }

                ComboBox switcher = FindIn<ComboBox>(window, "Wallet.Switcher")!;
                TextBlock? shown = switcher.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text == name);
                if (name.Length == 40 && (shown is null || shown.TextTrimming != TextTrimming.CharacterEllipsis || !Trimmed(shown)))
                {
                    failed.Add($"the long name is not trimmed (found={shown is not null})");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(failed.Count == 0,
            "Wallet bar ok: at 900 px a long watch-only mainnet name is trimmed while Refresh, Lock and the badges stay in the window.",
            "Wallet bar: " + string.Join("; ", failed));
    }
}
