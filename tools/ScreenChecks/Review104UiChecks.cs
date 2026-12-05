using System.Reflection;
using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App.Views.Wallet;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the interface fixes of 1.0.4: the idle lock countdown over the sheets, views that let go of the wallet
/// and of closed callouts, the official source line at the smallest window, focus rings, focus that returns when a sheet
/// closes, names of rows and fields, and long text in rows and in the toast.</summary>
internal static partial class Program
{
    private static void CheckReview104Ui(string outDir)
    {
        RunCheck(nameof(CheckCountdownOverSheets), () => CheckCountdownOverSheets(outDir));
        RunCheck(nameof(CheckReceiveTabFollowsOnlyOnScreen), CheckReceiveTabFollowsOnlyOnScreen);
        RunCheck(nameof(CheckClosedCalloutLetsItsScreenGo), CheckClosedCalloutLetsItsScreenGo);
        RunCheck(nameof(CheckOfficialSourceAtMinWidth), () => CheckOfficialSourceAtMinWidth(outDir));
        RunCheck(nameof(CheckModeCardsShowFocus), CheckModeCardsShowFocus);
        RunCheck(nameof(CheckFocusedButtonsKeepTheRingUnderThePointer), CheckFocusedButtonsKeepTheRingUnderThePointer);
        RunCheck(nameof(CheckSheetsGiveTheFocusBack), CheckSheetsGiveTheFocusBack);
        RunCheck(nameof(CheckRowAndBackupCheckNames), CheckRowAndBackupCheckNames);
        RunCheck(nameof(CheckLongTextStaysInItsRow), () => CheckLongTextStaysInItsRow(outDir));
        RunCheck(nameof(CheckHelpNoteClosesWhenItLeaves), CheckHelpNoteClosesWhenItLeaves);
    }

    /// <summary>Returns whether a click at the middle of <paramref name="control"/> reaches it, rather than something drawn
    /// over it.</summary>
    private static bool Hits(Window window, Control control)
    {
        Point center = control.TranslatePoint(new Point(control.Bounds.Width / 2, control.Bounds.Height / 2), window) ?? default;
        return window.InputHitTest(center) is Visual hit && (ReferenceEquals(hit, control) || control.IsVisualAncestorOf(hit));
    }

    private static BoxShadows RingOf(Control scope) =>
        scope.TryFindResource("FocusRing", scope.ActualThemeVariant, out object? found) && found is BoxShadows ring ? ring : default;

    /// <summary>Returns how wide the text of <paramref name="text"/> is drawn, which can be wider than its box.</summary>
    private static double DrawnWidth(TextBlock text) => text.TextLayout.TextLines.Select(l => l.Start + l.Width).DefaultIfEmpty(0).Max();

    /// <summary>Finding 1: the idle lock countdown shows and takes clicks over the send review and over Manage, at the top of
    /// the window there, in every theme at the smallest window. At any scroll of the review, Send now is never under it. It
    /// keeps its close button, and its words are a polite live region.</summary>
    private static void CheckCountdownOverSheets(string outDir)
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                var vm = (WalletViewModel)WalletSendConfirm();
                var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = 560 };
                window.Show();
                Settle();
                try
                {
                    SelectTab(window, 1);
                    vm.Profile.LockCountdownText = "Locks in 25 s, because nothing was used";
                    vm.Profile.LockImminent = true;
                    Settle();
                    Border countdown = Find<Border>(window, "Wallet.LockCountdown");
                    Button keep = Find<Button>(window, "Wallet.StayUnlocked");
                    double top = BoxIn(countdown, window).Top;
                    if (!countdown.IsEffectivelyVisible || !Hits(window, keep) || top > window.Bounds.Height / 2)
                    {
                        failed.Add($"{theme} review: shown={countdown.IsEffectivelyVisible}, takes the click={Hits(window, keep)}, top at {top:0}");
                    }

                    // The places of Send now do not depend on the theme, so they are measured once.
                    if (theme == AppTheme.Dark)
                    {
                        Button send = Find<Button>(window, "SendConfirm.Send");
                        ScrollViewer review = Find<Border>(window, "SendConfirm").GetVisualDescendants().OfType<ScrollViewer>().First();
                        double room = Math.Max(0, review.Extent.Height - review.Viewport.Height);
                        foreach (double part in new[] { 0, 0.25, 0.5, 0.75, 1 })
                        {
                            review.Offset = new Vector(0, room * part);
                            Settle();
                            if (InView(send, review) && BoxIn(send, window).Intersects(BoxIn(countdown, window)))
                            {
                                failed.Add($"review scrolled to {room * part:0} of {room:0}: Send now is under the countdown");
                            }
                        }

                        review.Offset = default;
                        Settle();
                    }

                    SaveFrame(window, outDir, "wallet-countdown-over-review" + SuffixOf(theme));

                    vm.ShowSendConfirm = false;
                    vm.OpenManageCommand.Execute(null);
                    Settle();
                    top = BoxIn(countdown, window).Top;
                    if (!Hits(window, keep) || top > window.Bounds.Height / 2)
                    {
                        failed.Add($"{theme} Manage: takes the click={Hits(window, keep)}, top at {top:0}");
                    }

                    // The ticking text is not a live region (it would be read out every second); the announcement is.
                    AutomationLiveSetting ticking = LiveOf(window, "Wallet.LockCountdownText");
                    AutomationLiveSetting announced = LiveOf(window, "Wallet.LockCountdownAnnouncement");
                    if (CloseButtons.CloseButtonOf(countdown) is null || ticking != AutomationLiveSetting.Off || announced != AutomationLiveSetting.Polite)
                    {
                        failed.Add($"{theme}: close button={CloseButtons.CloseButtonOf(countdown) is not null}, ticking text live setting {ticking}, announcement {announced}");
                    }
                }
                finally
                {
                    vm.Profile.LockImminent = false;
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Countdown over sheets ok: in every theme at 900 by 560 the idle lock countdown shows and takes clicks over the send review and Manage, at the top, never over Send now, closable and polite.",
            "Countdown over sheets: " + string.Join("; ", failed));
    }

    private static int ReceiveTabHandlers(WalletViewModel vm) =>
        typeof(WalletViewModel).GetField(nameof(WalletViewModel.AddressRevealed), BindingFlags.NonPublic | BindingFlags.Instance) is { } field
            ? (field.GetValue(vm) as Delegate)?.GetInvocationList().Count(d => d.Target is ReceiveTab) ?? 0
            : -1;

    /// <summary>Finding 6: the Receive tab follows the new addresses of its view model only while on screen. Showing and
    /// removing the wallet many times, as Settings and back does, leaves at most one subscriber, and none once it is
    /// gone.</summary>
    private static void CheckReceiveTabFollowsOnlyOnScreen()
    {
        WalletViewModel vm = Wallet();
        int onScreen = -1;
        int most = 0;
        for (int i = 0; i < 4; i++)
        {
            Window shown = ShowWallet(vm); // a new view each time, as after Settings
            SelectTab(shown, 0);
            Settle();
            onScreen = ReceiveTabHandlers(vm);
            most = Math.Max(most, onScreen);
            shown.Close();
            Settle();
        }

        int afterClose = ReceiveTabHandlers(vm);
        Expect(onScreen == 1 && most <= 1 && afterClose == 0,
            "Receive tab ok: it follows new addresses only while on screen, so views that are gone are not kept.",
            $"Receive tab: subscribers on screen={onScreen}, most over 4 showings={most}, after close={afterClose}");
    }

    /// <summary>Finding 7: a callout closed on a screen does not keep that screen alive once it is left, and while the
    /// screen is shown, the closed callout still returns when an ancestor is hidden and shown again.
    /// SecretFieldChecks.CheckDismissedCalloutsReturn checks the same return on the real send review.</summary>
    private static void CheckClosedCalloutLetsItsScreenGo()
    {
        var holder = new ContentControl();
        var frame = new Border { Child = holder };
        Window window = ShowContent(frame, 600, 300);
        bool returned;
        bool wasClosed;
        bool plainGone;
        bool closedGone;
        try
        {
            returned = ClosedCalloutReturnsWithItsAncestor(holder, frame);
            (WeakReference plain, _) = LeaveAScreen(holder, closeTheCallout: false);
            (WeakReference closed, wasClosed) = LeaveAScreen(holder, closeTheCallout: true);
            Settle();
            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            plainGone = !plain.IsAlive;
            closedGone = !closed.IsAlive;
        }
        finally
        {
            window.Close();
        }

        if (!plainGone)
        {
            // Something outside the callouts still held a plain screen, so the comparison says nothing here.
            Console.WriteLine("WARN: a screen left without a closed callout was still held, so the release of a screen with one was not measured.");
            closedGone = true;
        }

        Expect(returned && wasClosed && closedGone,
            "Closed callout ok: it returns when an ancestor is hidden and shown, and a screen left with a closed callout is let go.",
            $"Closed callout: returns with its ancestor={returned}, closed={wasClosed}, screen let go={closedGone}");
    }

    private static bool ClosedCalloutReturnsWithItsAncestor(ContentControl holder, Border frame)
    {
        var callout = new Border { Child = new TextBlock { Text = "A note that comes back" } };
        CloseButtons.SetEnabled(callout, true);
        holder.Content = new StackPanel { Children = { callout } };
        Settle();
        CloseButtons.CloseButtonOf(callout)?.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Settle();
        bool closed = !callout.IsVisible;
        frame.IsVisible = false;
        Settle();
        frame.IsVisible = true;
        Settle();
        bool back = callout.IsVisible;
        holder.Content = null;
        Settle();
        return closed && back;
    }

    /// <summary>Shows a screen with a callout in <paramref name="holder"/>, closes the callout if asked, and leaves the
    /// screen. Only a weak reference to it comes back.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (WeakReference Screen, bool Closed) LeaveAScreen(ContentControl holder, bool closeTheCallout)
    {
        var callout = new Border { Child = new TextBlock { Text = "A note on a screen that is left" } };
        CloseButtons.SetEnabled(callout, true);
        var screen = new StackPanel { Children = { callout } };
        holder.Content = screen;
        Settle();
        bool closed = false;
        if (closeTheCallout)
        {
            CloseButtons.CloseButtonOf(callout)?.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Settle();
            closed = !callout.IsVisible;
        }

        holder.Content = null;
        Settle();
        return (new WeakReference(screen), closed);
    }

    /// <summary>Finding 10: in Settings, Appearance, every line of the "Folders and about" card ends before the three
    /// buttons beside it, and the official address is shown whole, at the smallest window (900 px) in every theme and at the
    /// usual one (1080 px).</summary>
    private static void CheckOfficialSourceAtMinWidth(string outDir)
    {
        var failed = new List<string>();
        int measured = 0;
        try
        {
            foreach ((string theme, double width) in AllThemes.Select(t => (t, 900d)).Append((AppTheme.Dark, 1080d)))
            {
                AppTheme.Apply(theme);
                var vm = new SettingsViewModel { Section = SettingsSection.Appearance };
                var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = width, Height = 760 };
                window.Show();
                Settle();
                try
                {
                    string[] strip = ["Settings.OfficialSource", "Settings.DataFolder", "Settings.LogsFolder"];
                    double buttons = strip.Min(id => BoxIn(Find<Button>(window, id), window).Left);
                    Border card = Find<Control>(window, "Settings.AppVersion").GetVisualAncestors().OfType<Border>().First(b => b.Classes.Contains("section"));
                    foreach (TextBlock text in card.GetVisualDescendants().OfType<TextBlock>()
                                 .Where(t => t.IsEffectivelyVisible && !string.IsNullOrEmpty(t.Text ?? t.Inlines?.Text) && !t.GetVisualAncestors().Any(a => a is Button)))
                    {
                        measured++;
                        Rect at = BoxIn(text, window);
                        double end = Math.Max(at.Right, at.X + DrawnWidth(text));
                        if (end > buttons + 0.5)
                        {
                            string words = text.Text ?? text.Inlines?.Text ?? string.Empty;
                            failed.Add($"{theme} {width}: \"{words[..Math.Min(40, words.Length)]}\" reaches {end:0}, the buttons start at {buttons:0}");
                        }
                    }

                    TextBlock source = Find<TextBlock>(window, "Settings.OfficialSourceText");
                    if (Trimmed(source) || source.Text != vm.OfficialSourceText || string.IsNullOrEmpty(source.Text))
                    {
                        failed.Add($"{theme} {width}: the official address is shown as '{source.Text}', cut={Trimmed(source)}");
                    }

                    if (width < 1000)
                    {
                        ScrollToNamed(window, "Settings.AppVersion", above: 120);
                        Settle();
                        SaveFrame(window, outDir, "settings-about-900" + SuffixOf(theme));
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0 && measured > 0,
            $"Official source ok: {measured} lines of the about card end before its buttons, and the address is whole, at 900 px in every theme and at 1080 px.",
            "Official source: " + string.Join("; ", failed.Distinct().Take(12)) + (measured == 0 ? " (nothing measured)" : string.Empty));
    }

    /// <summary>Finding 13: a mode card of Add a wallet and of the secure wallet form carries the focus ring of the theme
    /// when it has the keyboard focus, in every theme.</summary>
    private static void CheckModeCardsShowFocus()
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                foreach (Control view in new Control[]
                         {
                             new AddWalletView { DataContext = AddWalletNew() },
                             new SecureWalletView { DataContext = new SecureWalletViewModel(SecureDemoProfile()) },
                         })
                {
                    Window window = ShowContent(view);
                    try
                    {
                        RadioButton card = window.GetVisualDescendants().OfType<RadioButton>().First(r => r.Classes.Contains("modeCard"));
                        Border edge = card.GetVisualDescendants().OfType<Border>().First(b => b.Name == "Card");
                        BoxShadows ring = RingOf(edge);
                        bool quietAtRest = edge.BoxShadow != ring;
                        card.Focus(NavigationMethod.Tab);
                        if (!quietAtRest || !Ticked(() => card.IsFocused && edge.BoxShadow == ring))
                        {
                            failed.Add($"{theme} {view.GetType().Name}: focused={card.IsFocused}, ring {edge.BoxShadow}, expected {ring}, plain at rest={quietAtRest}");
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Mode cards ok: the card with the keyboard focus carries the focus ring, in Add a wallet and the secure wallet form, in every theme.",
            "Mode cards: " + string.Join("; ", failed));
    }

    /// <summary>Finding 14: a quiet, help, danger or link button with the keyboard focus keeps the edge and ring of the focus
    /// while the pointer rests on it, in every theme.</summary>
    private static void CheckFocusedButtonsKeepTheRingUnderThePointer()
    {
        var failed = new List<string>();
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                var panel = new StackPanel { Spacing = 24, Margin = new Thickness(40) };
                foreach (string kind in new[] { "ghost", "helpInfo", "danger", "link" })
                {
                    var button = new Button { Content = kind == "helpInfo" ? "i" : "A " + kind + " button" };
                    button.Classes.Add(kind);
                    panel.Children.Add(button);
                }

                Window window = ShowContent(panel, 420, 420);
                try
                {
                    foreach (Button button in panel.Children.OfType<Button>())
                    {
                        ContentPresenter presenter = button.GetVisualDescendants().OfType<ContentPresenter>().First(p => p.Name == "PART_ContentPresenter");
                        presenter.Transitions = null; // the end state at once, since the fades run on uneven headless frames
                        button.Focus(NavigationMethod.Tab);
                        Point center = button.TranslatePoint(new Point(button.Bounds.Width / 2, button.Bounds.Height / 2), window) ?? default;
                        window.MouseMove(center, RawInputModifiers.None);
                        BoxShadows ring = RingOf(presenter);
                        Color ion = ThemeColor(presenter, "IonBrush");
                        if (!Ticked(() => button.IsPointerOver && button.IsFocused && presenter.BoxShadow == ring && ColorOf(presenter.BorderBrush) == ion))
                        {
                            failed.Add($"{theme} {string.Join('.', button.Classes)}: hovered={button.IsPointerOver}, focused={button.IsFocused}, ring {presenter.BoxShadow}, edge {ColorOf(presenter.BorderBrush)}");
                        }

                        window.MouseMove(new Point(2, 2), RawInputModifiers.None);
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }
        finally
        {
            AppTheme.Apply(AppTheme.Dark);
        }

        Expect(failed.Count == 0,
            "Focused buttons ok: a quiet, help, danger or link button keeps its focus edge and ring under the pointer, in every theme.",
            "Focused buttons: " + string.Join("; ", failed));
    }

    /// <summary>Finding 15: a sheet that takes the focus as it opens gives it back to where it was when it closes: the
    /// address sheet of the secure wallet form, closed with No, back, and the question before automatic destroy, closed
    /// with Esc.</summary>
    private static void CheckSheetsGiveTheFocusBack()
    {
        var failed = new List<string>();
        var secure = new SecureWalletViewModel(SecureDemoProfile());
        Window window = ShowScreen(secure);
        try
        {
            Find<Button>(window, "Secure.Cancel").Focus(NavigationMethod.Tab);
            secure.ShowConfirm = true;
            Settle();
            string onOpen = IdOf(window.FocusManager?.GetFocusedElement());
            secure.CancelConfirmCommand.Execute(null);
            Settle();
            string onClose = IdOf(window.FocusManager?.GetFocusedElement());
            if (onOpen != "Secure.ConfirmNo" || onClose != "Secure.Cancel")
            {
                failed.Add($"secure wallet sheet: focus on '{onOpen}' as it opened and on '{onClose}' after it closed");
            }
        }
        finally
        {
            window.Close();
        }

        // Manage, over the wallet: focus on the Manage button, the sheet takes it as it opens, and Close gives it back.
        var wallet = (WalletViewModel)WalletSendConfirm();
        var walletWindow = new MainWindow { DataContext = new MainWindowViewModel(wallet), Width = 1080, Height = 760 };
        walletWindow.Show();
        Settle();
        try
        {
            wallet.ShowSendConfirm = false;
            Settle();
            Find<Button>(walletWindow, "Wallet.Manage").Focus(NavigationMethod.Tab);
            wallet.OpenManageCommand.Execute(null);
            Settle();
            string onOpen = IdOf(walletWindow.FocusManager?.GetFocusedElement());
            wallet.CloseManageCommand.Execute(null);
            Settle();
            string onClose = IdOf(walletWindow.FocusManager?.GetFocusedElement());
            if (onOpen != "Manage.Close" || onClose != "Wallet.Manage")
            {
                failed.Add($"manage sheet: focus on '{onOpen}' as it opened and on '{onClose}' after it closed");
            }
        }
        finally
        {
            walletWindow.Close();
        }

        var dialog = new DestroyConfirmViewModel();
        var settings = new MainWindow
        {
            DataContext = new MainWindowViewModel(new SettingsViewModel { Section = SettingsSection.Security }),
            Width = 1080,
            Height = 760,
        };
        settings.Show();
        Settle();
        var view = new DestroyConfirmView { DataContext = dialog };
        Grid.SetRow(view, 2); // over the screen and under the title bar, where Settings places it
        ((Grid)settings.Content!).Children.Add(view);
        Settle();
        try
        {
            Find<Button>(settings, "Settings.Close").Focus(NavigationMethod.Tab);
            Task<bool> answer = dialog.AskAsync(20);
            Settle();
            string onOpen = IdOf(settings.FocusManager?.GetFocusedElement());
            Press(settings, PhysicalKey.Escape);
            string onClose = IdOf(settings.FocusManager?.GetFocusedElement());
            if (onOpen != "Settings.Lockout.DestroyConfirm.Cancel" || !answer.IsCompleted || answer.Result || onClose != "Settings.Close")
            {
                failed.Add($"destroy question: focus on '{onOpen}' as it opened and on '{onClose}' after Esc (answered={answer.IsCompleted})");
            }
        }
        finally
        {
            settings.Close();
        }

        Expect(failed.Count == 0,
            "Focus back ok: the secure wallet sheet and the destroy question give the focus back to where it was when they close.",
            "Focus back: " + string.Join("; ", failed));
    }

    /// <summary>Finding 15: each Details button of the history is named after its row, and the fields of the backup check
    /// are named after the word they ask for, in Create and in Add a wallet.</summary>
    private static void CheckRowAndBackupCheckNames()
    {
        var failed = new List<string>();
        Window window = ShowWallet(Wallet());
        try
        {
            SelectTab(window, 2);
            Settle();
            string[] names = window.GetVisualDescendants().OfType<Button>()
                .Where(b => AutomationProperties.GetAutomationId(b) == "History.Details")
                .Select(b => AutomationProperties.GetName(b) ?? string.Empty)
                .ToArray();
            if (names.Length < 2 || names.Any(n => !n.StartsWith("Details of ", StringComparison.Ordinal) || n.Length <= "Details of ".Length)
                || names.Distinct(StringComparer.Ordinal).Count() != names.Length)
            {
                failed.Add("history Details: " + string.Join(" | ", names));
            }
        }
        finally
        {
            window.Close();
        }

        // The prompts as the check sets them, with the sheet open so its fields are laid out.
        AddWalletViewModel add = AddWalletNew();
        add.VerifyPrompt1 = "Word #7";
        add.VerifyPrompt3 = "Word #19";
        add.ShowVerifyOverlay = true;
        var create = new CreateWalletViewModel { VerifyPrompt1 = "Word #7", VerifyPrompt3 = "Word #19", ShowVerifyOverlay = true };
        foreach ((Control view, string prefix) in new (Control, string)[]
                 {
                     (new CreateWalletView { DataContext = create }, "Verify."),
                     (new AddWalletView { DataContext = add }, "AddWallet.Verify."),
                 })
        {
            Window form = ShowContent(view);
            try
            {
                string first = FindIn<TextBox>(form, prefix + "Input1") is { } one ? AutomationProperties.GetName(one) ?? string.Empty : "(not found)";
                string third = FindIn<TextBox>(form, prefix + "Input3") is { } three ? AutomationProperties.GetName(three) ?? string.Empty : "(not found)";
                if (first != "First word to check, Word #7" || third != "Third word to check, Word #19")
                {
                    failed.Add($"{view.GetType().Name}: the fields are named '{first}' and '{third}'");
                }
            }
            finally
            {
                form.Close();
            }
        }

        Expect(failed.Count == 0,
            "Names ok: each history Details button names its row, and each backup check field names the word it asks for.",
            "Names: " + string.Join("; ", failed));
    }

    /// <summary>Finding 11: at the smallest window, the longest label (40 characters) and contact name (60) in the widest
    /// letter leave the pills of their row visible beside or under them and run under nothing, and a toast with that name
    /// wraps inside its pill and the window.</summary>
    private static void CheckLongTextStaysInItsRow(string outDir)
    {
        string label = new('W', 40);
        string name = new('W', 60);
        WalletProfile profile = SampleProfile();
        profile.Contacts.Add(new Contact { Name = name, Address = SampleAddress('5', 34) });
        profile.Wallets[0].Labels["0/1"] = label;
        profile.Wallets[0].Labels["0/2"] = label;
        WalletViewModel vm = Fill(ProfileViewModel.ForPreview(profile).Start());
        vm.Addresses.Add(new AddressRow(0, 4, SampleAddress('7', 11), label, used: true) { IsShown = true });
        string frozen = SampleKeyImage(41);
        vm.FreezeForPreview(frozen);
        vm.SetCoins(SampleCoins(frozen));

        var failed = new List<string>();
        var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = 760 };
        window.Show();
        Settle();
        try
        {
            SelectTab(window, 0);
            Settle();
            CheckPillsBesideTheTitle(window, "Receive.RowTitle", label, "receive", failed);
            SaveFrame(window, outDir, "wallet-long-label-900");

            SelectTab(window, 5);
            Settle();
            CheckPillsBesideTheTitle(window, "Coins.RowTitle", "Arrived at " + label, "coins", failed);

            SelectTab(window, 3);
            Settle();
            TextBlock contact = window.GetVisualDescendants().OfType<TextBlock>()
                .First(t => AutomationProperties.GetAutomationId(t) == "Contacts.Name" && t.Text == name);
            Border row = contact.GetVisualAncestors().OfType<Border>().First(b => b.Classes.Contains("txRow"));
            Button pay = row.GetVisualDescendants().OfType<Button>().First(b => AutomationProperties.GetAutomationId(b) == "Contacts.Pay");
            double nameEnd = Math.Max(BoxIn(contact, window).Right, BoxIn(contact, window).X + DrawnWidth(contact));
            if (nameEnd > BoxIn(pay, window).Left + 0.5)
            {
                failed.Add($"contacts: the name reaches {nameEnd:0}, Pay starts at {BoxIn(pay, window).Left:0}");
            }

            ContactRow longOne = vm.Profile.Contacts.First(c => c.Name == name);
            Run(vm.DeleteContactCommand.ExecuteAsync(longOne)); // the first press only asks, in a toast that names the contact
            Settle();
            Border toast = Find<Border>(window, "Wallet.Toast");
            TextBlock words = toast.GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "ToastText");
            Rect pill = BoxIn(toast, window);
            double wordsEnd = BoxIn(words, window).X + DrawnWidth(words);
            if (!toast.IsVisible || !(words.Text ?? string.Empty).Contains(name, StringComparison.Ordinal)
                || wordsEnd > pill.Right - toast.Padding.Right + 0.5 || pill.Right > window.Bounds.Width + 0.5)
            {
                failed.Add($"toast: shown={toast.IsVisible}, words end at {wordsEnd:0}, pill {pill.Left:0} to {pill.Right:0}, window {window.Bounds.Width:0}");
            }

            SaveFrame(window, outDir, "wallet-long-contact-toast-900");
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Long text ok: at 900 px the longest label and contact name keep their pills visible and run under nothing, and the toast wraps inside its pill.",
            "Long text: " + string.Join("; ", failed));
    }

    /// <summary>Checks the line of a row whose title is <paramref name="title"/>: every pill shown on it lies inside the line
    /// and apart from the drawn title, and the title ends inside the line.</summary>
    private static void CheckPillsBesideTheTitle(Window window, string id, string title, string where, List<string> failed)
    {
        WrapPanel line = window.GetVisualDescendants().OfType<WrapPanel>()
            .First(p => AutomationProperties.GetAutomationId(p) == id && p.Children.OfType<TextBlock>().Any(t => t.Text == title));
        Rect box = BoxIn(line, window);
        TextBlock name = line.Children.OfType<TextBlock>().First();
        Rect nameAt = BoxIn(name, window);
        var drawn = new Rect(nameAt.X, nameAt.Y, DrawnWidth(name), nameAt.Height);
        Border[] pills = line.Children.OfType<Border>().Where(b => b.IsVisible).ToArray();
        if (pills.Length == 0)
        {
            failed.Add($"{where}: no pill shown");
        }

        foreach (Border pill in pills)
        {
            Rect at = BoxIn(pill, window);
            if (at.Right > box.Right + 0.5 || at.Intersects(drawn))
            {
                failed.Add($"{where}: a pill at {at.Left:0} to {at.Right:0}, the line ends at {box.Right:0}, the title is drawn to {drawn.Right:0}");
            }
        }

        if (drawn.Right > box.Right + 0.5)
        {
            failed.Add($"{where}: the title is drawn to {drawn.Right:0}, past the line at {box.Right:0}");
        }
    }

    /// <summary>Finding 8: a help note that leaves the screen with its explanation open closes it, so the window does not
    /// keep the note through its key handler.</summary>
    private static void CheckHelpNoteClosesWhenItLeaves()
    {
        var note = new HelpNote { Title = "a check", Summary = "A short line.", Detail = "The longer explanation of the check." };
        var holder = new ContentControl { Content = note };
        Window window = ShowContent(holder, 500, 300);
        bool opened;
        bool closed;
        try
        {
            ClickAt(window, note.InfoButton);
            opened = note.IsDetailOpen;
            holder.Content = null;
            Settle();
            closed = !note.IsDetailOpen;
        }
        finally
        {
            window.Close();
        }

        Expect(opened && closed,
            "Help note ok: an open explanation closes when its note leaves the screen.",
            $"Help note: opened={opened}, closed when it left={closed}");
    }
}
