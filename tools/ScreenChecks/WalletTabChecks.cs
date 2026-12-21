using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the wallet tabs: Receive, Send and its review, History, Contacts, Tools and Coins.</summary>
internal static partial class Program
{
    private static void CheckWalletTabs(string outDir)
    {
        RunCheck(nameof(CheckAccentButtonIconsMatchTheirText), CheckAccentButtonIconsMatchTheirText);
        RunCheck(nameof(CheckHistoryNoteEndsInEllipsis), CheckHistoryNoteEndsInEllipsis);
        RunCheck(nameof(CheckHistorySearchHintFits), CheckHistorySearchHintFits);
        RunCheck(nameof(CheckReceiveFitsTheFirstScreen), () => CheckReceiveFitsTheFirstScreen(outDir));
        RunCheck(nameof(CheckCopyIconTurnsIntoACheck), CheckCopyIconTurnsIntoACheck);
        RunCheck(nameof(CheckCopyToastYieldsToTheSwapWarning), () => CheckCopyToastYieldsToTheSwapWarning(outDir));
        RunCheck(nameof(CheckHistoryChevronTurnsWhenARowOpens), () => CheckHistoryChevronTurnsWhenARowOpens(outDir));
        RunCheck(nameof(CheckBalanceDimsItsLastDecimals), () => CheckBalanceDimsItsLastDecimals(outDir));
        RunCheck(nameof(CheckToolsShowOneToolWithRoomForItsFields), () => CheckToolsShowOneToolWithRoomForItsFields(outDir));
        RunCheck(nameof(CheckContactsShowInitialsInTheirOwnHue), () => CheckContactsShowInitialsInTheirOwnHue(outDir));
        RunCheck(nameof(CheckCoinsCanBeFilteredAndSorted), () => CheckCoinsCanBeFilteredAndSorted(outDir));
        RunCheck(nameof(CheckLongListsDrawOnlyWhatShows), CheckLongListsDrawOnlyWhatShows);
        CheckSendForm(outDir);
    }

    /// <summary>Runs one check, so a missing control fails that check instead of stopping the run.</summary>
    private static void RunCheck(string name, Action check)
    {
        try
        {
            check();
        }
        catch (InvalidOperationException ex)
        {
            Failures.Add($"{name}: {ex.Message}");
        }
    }

    /// <summary>Saves what the window shows as <paramref name="file"/>.png in <paramref name="outDir"/>, a render for review.</summary>
    private static void SaveShot(Window window, string outDir, string file)
    {
        using var frame = window.CaptureRenderedFrame();
        frame!.Save(Path.Combine(outDir, file + ".png"), Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
    }

    /// <summary>Returns where <paramref name="control"/> is drawn within <paramref name="root"/>.</summary>
    private static Rect BoxIn(Control control, Visual root) =>
        new Rect(control.Bounds.Size).TransformToAABB(control.TransformToVisual(root)!.Value);

    /// <summary>Returns whether all of <paramref name="control"/> lies in the visible area of the scroll viewer.</summary>
    private static bool FullyInView(Control control, ScrollViewer viewer) =>
        control.IsEffectivelyVisible && BoxIn(control, viewer) is var box && box.Top >= -0.5 && box.Bottom <= viewer.Bounds.Height + 0.5;

    private static Color? ColorOf(IBrush? brush) => (brush as ISolidColorBrush)?.Color;

    private static Color ThemeColor(Control scope, string key) =>
        scope.TryFindResource(key, scope.ActualThemeVariant, out object? v) && v is ISolidColorBrush b ? b.Color : default;

    /// <summary>Checks that the icon and label of a primary button are drawn at rest in the ink set for them (AccentText), in
    /// both themes and on every tab, so the icon never takes the white of the theme beside a dark label. A button whose
    /// content is a plain string is covered too.</summary>
    private static void CheckAccentButtonIconsMatchTheirText()
    {
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = Wallet();
            vm.StartupFailed = true; // the Retry button, whose content is a plain string
            Window window = ShowWallet(vm);
            try
            {
                var wrong = new List<string>();
                int seen = 0;
                for (int tab = 0; tab < 6; tab++)
                {
                    SelectTab(window, tab);
                    Settle();
                    if (tab == 3)
                    {
                        vm.NewContactCommand.Execute(null); // the Save contact button
                        Settle();
                    }

                    foreach (Button button in window.GetVisualDescendants().OfType<Button>().Where(b => b.Classes.Contains("accent") && b.IsEffectivelyVisible))
                    {
                        Color want = ThemeColor(button, "AccentText");
                        foreach (Control part in button.GetVisualDescendants().OfType<Control>().Where(c => c is Icon or TextBlock))
                        {
                            Color? got = ColorOf(part is Icon icon ? icon.Foreground : ((TextBlock)part).Foreground);
                            seen++;
                            if (got != want)
                            {
                                wrong.Add($"{Avalonia.Automation.AutomationProperties.GetAutomationId(button)} {part.GetType().Name} {got}");
                            }
                        }
                    }
                }

                Expect(wrong.Count == 0 && seen >= 12,
                    $"Accent buttons ok ({theme}): {seen} icons and labels on primary buttons are drawn in the ink set for them.",
                    $"Accent buttons ({theme}): {seen} parts seen, not in the label's ink: {string.Join("; ", wrong.Distinct())}");
            }
            finally
            {
                window.Close();
                AppTheme.Apply(AppTheme.Dark);
            }
        }
    }

    /// <summary>Checks that the note of a transaction row takes the room its labels leave and ends in an ellipsis, so the clip
    /// never cuts through a glyph and a longer note or more labels never push text out of sight.</summary>
    private static void CheckHistoryNoteEndsInEllipsis()
    {
        var wrong = new List<string>();
        int seen = 0, trimmed = 0;
        foreach (double width in new[] { 1080.0, 900.0, 640.0 })
        {
            WalletViewModel vm = Wallet();
            vm.HistoryDetailed = true; // the note cell of the ledger, since the two-line rows put the note on their second line
            HistoryRow row = vm.History.First(r => r.Title == "Received" && r.Labels.Count > 0 && r.HasNote);
            row.Note = "Invoice 2031-052 for the autumn consulting retainer, paid in two parts";
            var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = width, Height = 760 };
            window.Show();
            Settle();
            try
            {
                SelectTab(window, 2);
                Settle();
                foreach (TextBlock note in window.GetVisualDescendants().OfType<TextBlock>()
                             .Where(t => t.IsEffectivelyVisible && t.Classes.Contains("caption") && t.FontStyle == Avalonia.Media.FontStyle.Italic && t.Text is { Length: > 0 }))
                {
                    if (note.Bounds.Width < 1)
                    {
                        continue; // with no room the cell shows the title and labels alone
                    }

                    seen++;
                    Visual cell = note.GetVisualParent()!;
                    Rect box = new Rect(note.Bounds.Size).TransformToAABB(note.TransformToVisual(cell)!.Value);
                    var natural = new TextBlock { Text = note.Text, FontFamily = note.FontFamily, FontSize = note.FontSize, FontStyle = note.FontStyle, FontWeight = note.FontWeight };
                    natural.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                    bool cut = natural.DesiredSize.Width > note.Bounds.Width + 0.5;
                    trimmed += cut ? 1 : 0;
                    if (box.Right > ((Control)cell).Bounds.Width + 0.5 || (cut && note.TextTrimming != Avalonia.Media.TextTrimming.CharacterEllipsis))
                    {
                        wrong.Add($"{width:0} px: the note spans {box.Left:0}-{box.Right:0} in a cell {((Control)cell).Bounds.Width:0} wide, trimming {note.TextTrimming}");
                    }
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(wrong.Count == 0 && seen >= 2 && trimmed >= 1,
            $"History note ok: {seen} notes stay inside their cell, {trimmed} of them ending in an ellipsis.",
            $"History note: {seen} seen, {trimmed} trimmed; {string.Join("; ", wrong)}");
    }

    /// <summary>Checks that the hint of the search box reads whole ("Search labels, notes, IDs") in a box 220 wide.</summary>
    private static void CheckHistorySearchHintFits()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 2);
            Settle();
            TextBox search = Find<TextBox>(window, "History.Search");
            TextBlock hint = search.GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "PART_Placeholder");
            // The hint is laid out at its own width and clipped by the scroll viewer of the box, which is the room it has.
            double room = search.GetVisualDescendants().OfType<ScrollViewer>().First(v => v.Name == "PART_ScrollViewer").Bounds.Width;
            var natural = new TextBlock { Text = hint.Text, FontFamily = hint.FontFamily, FontSize = hint.FontSize, FontWeight = hint.FontWeight };
            natural.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Expect(room + 0.5 >= natural.DesiredSize.Width,
                $"History search ok: the hint ({natural.DesiredSize.Width:0} px) fits its box ({room:0} px).",
                $"History search: the hint needs {natural.DesiredSize.Width:0} px and the box gives it {room:0}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks the Receive tab at the default window size, where the balance card leaves the tab about 365 px. The
    /// code stays centered above the address; the code, the address and Copy address (and, with a request typed, the request
    /// line and Copy payment link) show whole; and the payment request row has begun at the fold, so the request and the
    /// address list are one short scroll away. The address still reads whole.</summary>
    private static void CheckReceiveFitsTheFirstScreen(string outDir)
    {
        var hidden = new List<string>();
        bool centered = false, whole = false;
        foreach (bool request in new[] { false, true })
        {
            WalletViewModel vm = Wallet();
            if (request)
            {
                vm.RequestAmountText = "0.35";
                vm.RequestDescription = "Invoice 2031-053";
            }

            Window window = ShowWallet(vm);
            try
            {
                SelectTab(window, 0);
                Settle();
                ScrollViewer viewer = Find<Control>(window, "Receive.Qr").GetVisualAncestors().OfType<ScrollViewer>().First();
                string[] ids = ["Receive.Qr", "Receive.Address", "Receive.Copy"];
                foreach (string id in request ? ids.Concat(["Receive.CopyLink", "Receive.RequestContents"]) : ids)
                {
                    if (!FullyInView(Find<Control>(window, id), viewer))
                    {
                        hidden.Add($"{id}{(request ? " (with a request)" : string.Empty)}");
                    }
                }

                foreach (string id in new[] { "Receive.RequestAmount", "Receive.RequestDescription" })
                {
                    if (BoxIn(Find<Control>(window, id), viewer).Top > viewer.Bounds.Height - 6)
                    {
                        hidden.Add($"{id} (not begun at the fold{(request ? ", with a request" : string.Empty)})");
                    }
                }

                if (!request)
                {
                    SelectableTextBlock address = Find<SelectableTextBlock>(window, "Receive.Address");
                    Rect qr = BoxIn(Find<Control>(window, "Receive.Qr"), window);
                    Rect addressBox = BoxIn(address, window);
                    centered = Math.Abs(qr.Center.X - addressBox.Center.X) < 2 && qr.Bottom <= addressBox.Top;
                    whole = address.Text == vm.ReceiveAddress;
                    // The header of the address list (label field, New subaddress) is within a page and a half of the top.
                    Control newLabel = Find<Control>(window, "Receive.NewLabel");
                    if (BoxIn(newLabel, viewer).Bottom > viewer.Bounds.Height * 2)
                    {
                        hidden.Add($"Receive.NewLabel (at {BoxIn(newLabel, viewer).Top:0} in a view {viewer.Bounds.Height:0} high)");
                    }

                    SaveShot(window, outDir, "wallet-receive-first-screen");
                }
                else
                {
                    SaveShot(window, outDir, "wallet-receive-first-screen-request");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(hidden.Count == 0 && centered && whole,
            "Receive layout ok: the code is centered above the address, the address and Copy address are whole in the first screen, the request row begins at the fold, and the label field is within a page and a half.",
            $"Receive layout: below the fold or out of view: [{string.Join(", ", hidden)}]; centered={centered}, whole={whole}");
    }

    /// <summary>Checks that the icon of Copy address becomes a check for 1.2 s once the address is on the clipboard, and only
    /// for a copy of the address shown, so a copy from another row leaves it alone.</summary>
    private static void CheckCopyIconTurnsIntoACheck()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            if (window.Clipboard is null)
            {
                Failures.Add("Copy check: the headless window offers no clipboard to check with.");
                return;
            }

            SelectTab(window, 0);
            Settle();
            Button copy = Find<Button>(window, "Receive.Copy");
            Icon? copyIcon = copy.GetVisualDescendants().OfType<Icon>().FirstOrDefault(i => i.Classes.Contains("copyIcon"));
            Icon? checkIcon = copy.GetVisualDescendants().OfType<Icon>().FirstOrDefault(i => i.Classes.Contains("checkIcon"));
            if (copyIcon is null || checkIcon is null)
            {
                Failures.Add("Copy check: the Copy address button has no copy icon and check icon to swap.");
                return;
            }

            bool before = !vm.AddressCopied && copyIcon.Opacity > 0.99 && checkIcon.Opacity < 0.01;

            vm.CopyAddressCommand.Execute(vm.Addresses[2]); // the address of another row, so no check
            Run(Task.Delay(400));
            bool otherQuiet = !vm.AddressCopied && checkIcon.Opacity < 0.01;

            vm.CopyAddressCommand.Execute(null);
            Run(Task.Delay(500));
            bool during = vm.AddressCopied && checkIcon.Opacity > 0.99 && copyIcon.Opacity < 0.01;

            Run(Task.Delay(1300));
            bool after = !vm.AddressCopied && copyIcon.Opacity > 0.99 && checkIcon.Opacity < 0.01;
            Expect(before && otherQuiet && during && after,
                "Copy check ok: the icon becomes a check for a moment after the shown address is copied, then turns back.",
                $"Copy check: before={before}, other row quiet={otherQuiet}, during={during} (check {checkIcon.Opacity:0.00}, copy {copyIcon.Opacity:0.00}), after={after}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that the toast saying the copy clears in 30 s keeps clear of what was copied and goes when another
    /// program swaps the address, since the warning at the top then says otherwise, while a newer toast about something
    /// else keeps running.</summary>
    private static void CheckCopyToastYieldsToTheSwapWarning(string outDir)
    {
        WalletViewModel wallet = Wallet();
        Window window = ShowWallet(wallet);
        var shell = (MainWindowViewModel)window.DataContext!;
        try
        {
            if (window.Clipboard is not { } clipboard)
            {
                Failures.Add("Copy toast: the headless window offers no clipboard to check with.");
                return;
            }

            SelectTab(window, 0);
            Settle();
            Control toast = Find<Control>(window, "Wallet.Toast");
            string ToastText() => toast.GetVisualDescendants().OfType<TextBlock>().First().Text ?? string.Empty;

            // Clear of the address and the code, with and without a warning on screen, which moves the page down.
            var overlaps = new List<string>();
            foreach (bool banner in new[] { false, true })
            {
                if (banner)
                {
                    shell.ShowNotice(MainWindowViewModel.ClipboardSwapNotice, warning: true);
                }

                Settle();
                wallet.CopyAddressCommand.Execute(null);
                Run(Task.Delay(400));
                Rect box = BoxIn(toast, window);
                if (toast.IsVisible && box.Right >= window.Bounds.Width / 2)
                {
                    overlaps.Add($"{(banner ? "with" : "without")} a warning: the toast {box} reaches the middle of the window, where centered addresses and titles are");
                }

                foreach (string id in new[] { "Receive.Address", "Receive.Qr", "Receive.Copy" })
                {
                    if (toast.IsVisible && box.Intersects(BoxIn(Find<Control>(window, id), window)))
                    {
                        overlaps.Add($"{(banner ? "with" : "without")} a warning: the toast {box} covers {id}");
                    }
                }

                if (banner)
                {
                    SaveShot(window, outDir, "wallet-copy-toast");
                    shell.DismissNoticeCommand.Execute(null);
                }
            }

            // At the swap the copy toast goes and the warning stays.
            wallet.CopyAddressCommand.Execute(null);
            Run(Task.Delay(300));
            bool shown = toast.IsVisible && ToastText().Contains("copied", StringComparison.Ordinal);
            Run(clipboard.SetTextAsync(SampleAddress(wallet.ReceiveAddress[0], 999))); // what a clipboard hijacker does
            Run(Task.Delay(700));
            bool told = shell.Notice == MainWindowViewModel.ClipboardSwapNotice;
            bool gone = !toast.IsVisible;
            SaveShot(window, outDir, "clipboard-swap-toast-gone");
            shell.DismissNoticeCommand.Execute(null);

            // Another message arrived in between, so it stays.
            wallet.CopyAddressCommand.Execute(null);
            Run(Task.Delay(300));
            wallet.AddressCreated(wallet.Addresses[1].Address, null); // the toast "New subaddress added."
            Run(Task.Delay(100));
            Run(clipboard.SetTextAsync(SampleAddress(wallet.ReceiveAddress[0], 1999)));
            Run(Task.Delay(700));
            bool newerStays = toast.IsVisible && ToastText() == "A new subaddress is added.";
            shell.DismissNoticeCommand.Execute(null);

            Expect(overlaps.Count == 0 && shown && told && gone && newerStays,
                "Copy toast ok: the toast keeps clear of the address and the code, goes when a swap is caught, and leaves a newer message alone.",
                $"Copy toast: overlaps=[{string.Join("; ", overlaps)}], shown={shown}, swap told={told}, toast gone={gone}, newer message stays={newerStays}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that the chevron at the end of a History row points up while its details are open and down again once
    /// they close.</summary>
    private static void CheckHistoryChevronTurnsWhenARowOpens(string outDir)
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 2);
            Settle();
            Icon[] chevrons = window.GetVisualDescendants().OfType<Button>()
                .Where(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "History.Details")
                .Select(b => b.GetVisualDescendants().OfType<Icon>().First()).ToArray();
            double Turn(Icon icon) => icon.RenderTransform is Avalonia.Media.Transformation.TransformOperations ops ? ops.Value.M11 : 1d; // cosine of the angle

            bool allDown = chevrons.Length >= 3 && chevrons.All(i => Turn(i) > 0.99);
            vm.ToggleRowCommand.Execute(vm.History[1]);
            Pump(500);
            bool openUp = Turn(chevrons[1]) < -0.99 && Turn(chevrons[0]) > 0.99 && Turn(chevrons[2]) > 0.99;
            SaveShot(window, outDir, "wallet-history-details-chevron");
            vm.ToggleRowCommand.Execute(vm.History[1]);
            Pump(500);
            bool closedDown = chevrons.All(i => Turn(i) > 0.99);
            Expect(allDown && openUp && closedDown,
                "History chevron ok: the chevron points up on the open row, down on the others, and down again once the row closes.",
                $"History chevron: all down at first={allDown}, open row up={openUp} ({Turn(chevrons[1]):0.00}), down again={closedDown}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that the first four decimals of the balance are bright and the other eight dimmed in both themes, with
    /// every digit still present, since the whole figure is what is announced and what a copy of the text holds.</summary>
    private static void CheckBalanceDimsItsLastDecimals(string outDir)
    {
        var wrong = new List<string>();
        (decimal Balance, string Head, string Tail)[] cases =
        [
            (12.483017420331m, ".4830", "17420331"),
            (0.5m, ".5", string.Empty),
            (0.00001m, ".0000", "1"),
            (12m, string.Empty, string.Empty),
        ];
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            foreach ((decimal balance, string head, string tail) in cases)
            {
                WalletViewModel vm = Wallet();
                vm.Balance = balance;
                Window window = ShowWallet(vm);
                try
                {
                    var text = (TextBlock)Find<Control>(window, "Wallet.Balance");
                    var runs = text.Inlines!.OfType<Avalonia.Controls.Documents.Run>().ToArray();
                    bool shape = runs.Length == 3 && runs[1].Text == head && runs[2].Text == tail
                                 && string.Concat(runs.Select(r => r.Text)) == vm.BalanceDisplay;
                    Color headWant = ThemeColor(text, "ArcBrightBrush"), tailWant = ThemeColor(text, "TextTertiary");
                    bool inks = runs.Length == 3 && ColorOf(runs[1].Foreground) == headWant && ColorOf(runs[2].Foreground) == tailWant;
                    if (!shape || !inks)
                    {
                        wrong.Add($"{theme} {balance}: runs [{string.Join("|", runs.Select(r => r.Text))}] shape={shape} inks={inks}");
                    }

                    if (theme == AppTheme.Dark && balance == 12.483017420331m)
                    {
                        SaveShot(window, outDir, "wallet-balance-digits");
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        WalletViewModel hidden = Wallet();
        hidden.HideBalances = true;
        bool masked = hidden.BalanceFractionHead.Length == 0 && hidden.BalanceFractionTail.Length == 0 && hidden.BalanceDisplay.All(c => c == '\u25CF');
        hidden.HideBalances = false;
        Expect(wrong.Count == 0 && masked,
            "Balance digits ok: the first four decimals are bright and the other eight dimmed, in both themes, and masked amounts show no digit.",
            $"Balance digits: masked={masked}; {string.Join("; ", wrong)}");
    }

    /// <summary>Checks that the Tools tab shows one tool at a time, chosen with the chips above it, and that a transaction ID
    /// or key (64 hex characters) shows whole in its box.</summary>
    private static void CheckToolsShowOneToolWithRoomForItsFields(string outDir)
    {
        var wrong = new List<string>();
        foreach (double width in new[] { 1080.0, 900.0 })
        {
            WalletViewModel vm = (WalletViewModel)WalletTools();
            var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = width, Height = 760 };
            window.Show();
            Settle();
            try
            {
                SelectTab(window, 4);
                Settle();
                foreach (string id in new[] { "Proof.TxId", "Proof.TxKey" })
                {
                    TextBox box = Find<TextBox>(window, id);
                    var natural = new TextBlock { Text = new string('f', 64), FontFamily = box.FontFamily, FontSize = box.FontSize, FontWeight = box.FontWeight };
                    natural.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                    double room = box.GetVisualDescendants().OfType<ScrollViewer>().First(v => v.Name == "PART_ScrollViewer").Bounds.Width;
                    if (!box.IsEffectivelyVisible || room + 0.5 < natural.DesiredSize.Width)
                    {
                        wrong.Add($"{width:0} px: {id} needs {natural.DesiredSize.Width:0} px and has {room:0}");
                    }
                }

                if (width == 1080.0)
                {
                    SaveShot(window, outDir, "wallet-tools-payment");
                }
            }
            finally
            {
                window.Close();
            }
        }

        // One tool at a time, picked with a chip (a radio button, so the arrow keys move between them), and Prove this
        // payment from History opens the proof of that payment whichever tool was open.
        WalletViewModel tools = (WalletViewModel)WalletTools();
        Window shown = ShowWallet(tools);
        try
        {
            SelectTab(shown, 4);
            Settle();
            bool Visible(string id) => shown.GetVisualDescendants().OfType<Control>()
                .Any(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == id && c.IsEffectivelyVisible);
            string[] firstControl = ["Proof.Verify", "Tools.Sign", "Tools.CreateReserve", "Tools.RescanSpent", "Offline.Needs"];
            string[] chips = ["Tools.SectionPayment", "Tools.SectionMessages", "Tools.SectionBalance", "Tools.SectionMaintenance", "Tools.SectionOffline"];
            for (int tool = 0; tool < chips.Length; tool++)
            {
                RadioButton chip = Find<RadioButton>(shown, chips[tool]);
                if (!chip.Focusable || !chip.IsTabStop || !chip.IsEnabled)
                {
                    wrong.Add($"{chips[tool]} cannot take the keyboard");
                }

                chip.IsChecked = true;
                Settle();
                for (int other = 0; other < chips.Length; other++)
                {
                    if (Visible(firstControl[other]) != (other == tool))
                    {
                        wrong.Add($"tool {tool}: {firstControl[other]} visible={Visible(firstControl[other])}");
                    }
                }

                if (tools.ToolsSection != tool)
                {
                    wrong.Add($"chip {tool} left the section at {tools.ToolsSection}");
                }
            }

            tools.ToolsSection = 2;
            tools.ProveRowCommand.Execute(tools.History.First(r => r.IsOutgoing));
            Settle();
            if (tools.ToolsSection != 0 || tools.SelectedTab != 4)
            {
                wrong.Add($"Prove this payment opened tool {tools.ToolsSection} on tab {tools.SelectedTab}");
            }
        }
        finally
        {
            shown.Close();
        }

        Expect(wrong.Count == 0,
            "Tools ok: one tool at a time behind chips the keyboard reaches, the transaction ID and key shown whole, and Prove this payment opens the proof of that payment.",
            "Tools: " + string.Join("; ", wrong));
    }

    /// <summary>Checks that the avatar of a contact is its initials on a tint of a hue of its own. The letters follow the name
    /// and the hue follows the id of the contact, so it survives a rename and is the same on every run.</summary>
    private static void CheckContactsShowInitialsInTheirOwnHue(string outDir)
    {
        var wrong = new List<string>();
        (string Name, string Want)[] names =
        [
            ("Juno's Prints", "JP"), ("Mira", "M"), ("  lena  (design work) ", "LD"), ("one two three", "OT"), ("O'Brien", "O"),
            ("(?) x", "X"), ("\u5C71\u7530 \u592A\u90CE", "\u5C71\u592A"), ("\U0001F642", "\U0001F642"), ("   ", "?"), (string.Empty, "?"),
        ];
        foreach ((string name, string want) in names)
        {
            string got = Xrypt.App.ViewModels.ContactAvatar.Initials(name);
            if (got != want)
            {
                wrong.Add($"initials of '{name}' are '{got}', not '{want}'");
            }
        }

        string id = "3f2a9c41d0b7e5586a1c9d0e4b7a2f13";
        double hue = Xrypt.App.ViewModels.ContactAvatar.Hue(id);
        if (hue is < 0 or >= 360 || hue != Xrypt.App.ViewModels.ContactAvatar.Hue(id))
        {
            wrong.Add($"hue {hue}");
        }

        var seen = Enumerable.Range(0, 60).Select(i => Xrypt.App.ViewModels.ContactAvatar.Hue("contact-" + i)).Distinct().Count();
        if (seen < 30)
        {
            wrong.Add($"60 ids make only {seen} hues");
        }

        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = Wallet();
            Window window = ShowWallet(vm);
            try
            {
                SelectTab(window, 3);
                Settle();
                Border[] avatars = window.GetVisualDescendants().OfType<Border>().Where(b => b.Classes.Contains("avatar") && b.IsEffectivelyVisible).ToArray();
                if (avatars.Length != vm.Profile.Contacts.Count || avatars.Length < 2)
                {
                    wrong.Add($"{theme}: {avatars.Length} avatars for {vm.Profile.Contacts.Count} contacts");
                    continue;
                }

                for (int i = 0; i < avatars.Length; i++)
                {
                    ContactRow contact = vm.Profile.Contacts[i];
                    TextBlock? letters = avatars[i].Child as TextBlock;
                    bool icon = avatars[i].GetVisualDescendants().OfType<Icon>().Any();
                    Color? fill = ColorOf(avatars[i].Background);
                    double shownHue = fill is { } c ? new HslColor(c).H : -1;
                    double apart = Math.Abs(shownHue - contact.Hue);
                    if (letters?.Text != contact.Initials || icon || fill is null || Math.Min(apart, 360 - apart) > 1.5 || fill.Value.A is < 45 or > 58
                        || ColorOf(letters?.Foreground) != ThemeColor(avatars[i], "TextPrimary"))
                    {
                        wrong.Add($"{theme}: avatar {i} shows '{letters?.Text}' (icon={icon}), fill hue {shownHue:0} alpha {fill?.A} for hue {contact.Hue:0}");
                    }
                }

                if (avatars.Length >= 2 && avatars[0].Background is ISolidColorBrush a && avatars[1].Background is ISolidColorBrush b && a.Color == b.Color)
                {
                    wrong.Add($"{theme}: two contacts share a tint");
                }

                // A rename changes the letters and keeps the color.
                ContactRow first = vm.Profile.Contacts[0];
                double before = first.Hue;
                string was = first.Name;
                first.Model.Name = "Zed Zebra";
                first.Changed();
                Settle();
                if (first.Initials != "ZZ" || first.Hue != before || (avatars[0].Child as TextBlock)?.Text != "ZZ")
                {
                    wrong.Add($"{theme}: after a rename the letters are '{first.Initials}' and the hue {first.Hue} (was {before})");
                }

                first.Model.Name = was;
                first.Changed();
                if (theme == AppTheme.Dark)
                {
                    SaveShot(window, outDir, "wallet-contacts-avatars");
                }
            }
            finally
            {
                window.Close();
                AppTheme.Apply(AppTheme.Dark);
            }
        }

        Expect(wrong.Count == 0,
            "Contact avatars ok: initials on a tint of a hue of the contact, in both themes, kept through a rename.",
            "Contact avatars: " + string.Join("; ", wrong));
    }

    /// <summary>Checks that the Coins tab can be narrowed to spendable, frozen or maturing coins and ordered by amount or age,
    /// like History. The summary and the send summary still count the whole account, a filter that hides every coin says
    /// so, and the chips are reachable by keyboard.</summary>
    private static void CheckCoinsCanBeFilteredAndSorted(string outDir)
    {
        var wrong = new List<string>();
        WalletViewModel vm = (WalletViewModel)WalletCoins();
        string Amounts() => string.Join("|", vm.Coins.Select(c => c.Output.Amount / 1_000_000_000UL));
        string all = Amounts(); // 8000, 3371, 612, 500
        if (all != "8000|3371|612|500")
        {
            wrong.Add($"all, largest first: {all}");
        }

        string summary = vm.CoinsSummary;
        vm.CoinFilter = 1;
        string spendable = Amounts();
        vm.CoinFilter = 2;
        string frozen = Amounts();
        vm.CoinFilter = 3;
        string maturing = Amounts();
        vm.CoinFilter = 0;
        vm.CoinSort = 1;
        string oldest = Amounts(); // by block 8000 (1,711,902), 612 (1,712,371), 3371 (1,712,380), then the one still in the pool
        vm.CoinSort = 0;
        if (spendable != "3371" || frozen != "8000" || maturing != "612|500" || oldest != "8000|612|3371|500")
        {
            wrong.Add($"spendable '{spendable}', frozen '{frozen}', maturing '{maturing}', oldest first '{oldest}'");
        }

        vm.CoinFilter = 2;
        if (vm.CoinsSummary != summary || !vm.HasFrozen || vm.NoCoinsMatch)
        {
            wrong.Add($"a filter changed the summary '{vm.CoinsSummary}' (was '{summary}')");
        }

        vm.CoinFilter = 0;

        // A filter that hides every coin says so, which differs from the empty state of an account with none.
        vm.SetCoins([new OwnedOutput { Amount = 5_000_000_000_000, KeyImage = SampleKeyImage(50), TxHash = SampleTxId(50), BlockHeight = 1_712_000, Unlocked = true }]);
        vm.CoinFilter = 2;
        bool noMatch = vm.NoCoinsMatch && vm.Coins.Count == 0 && vm.HasCoins;
        vm.CoinFilter = 0;
        vm.SetCoins([]);
        bool noneAtAll = !vm.NoCoinsMatch && !vm.HasCoins;
        if (!noMatch || !noneAtAll)
        {
            wrong.Add($"no match state={noMatch}, empty account state={noneAtAll}");
        }

        // On the screen.
        vm = (WalletViewModel)WalletCoins();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 5);
            Settle();
            string[] chips = ["Coins.FilterAll", "Coins.FilterSpendable", "Coins.FilterFrozen", "Coins.FilterMaturing"];
            foreach (string id in chips)
            {
                RadioButton chip = Find<RadioButton>(window, id);
                if (!chip.IsEffectivelyVisible || !chip.Focusable || !chip.IsTabStop)
                {
                    wrong.Add($"{id} is not there to use");
                }
            }

            ItemsControl list = Find<ItemsControl>(window, "Coins.List");
            int Rows() => list.GetVisualDescendants().OfType<Button>().Count(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "Coins.CopyTxId");
            int shownAll = Rows();
            Find<RadioButton>(window, "Coins.FilterMaturing").IsChecked = true;
            Settle();
            int shownMaturing = Rows();
            bool filterReached = vm.CoinFilter == 3;
            Find<RadioButton>(window, "Coins.FilterFrozen").IsChecked = true;
            Settle();
            SaveShot(window, outDir, "wallet-coins-filtered");
            vm.SetCoins([new OwnedOutput { Amount = 5_000_000_000_000, KeyImage = SampleKeyImage(50), TxHash = SampleTxId(50), BlockHeight = 1_712_000, Unlocked = true }]);
            Settle();
            bool noMatchShown = Find<Control>(window, "Coins.NoMatches").IsEffectivelyVisible && !Find<Control>(window, "Coins.Empty").IsEffectivelyVisible;

            ComboBox sort = Find<ComboBox>(window, "Coins.Sort");
            bool sorter = sort.IsEffectivelyVisible && sort.ItemCount == 2 && sort.Focusable;
            if (shownAll != 4 || shownMaturing != 2 || !filterReached || !noMatchShown || !sorter)
            {
                wrong.Add($"rows all={shownAll} maturing={shownMaturing}, chip reached the model={filterReached}, no-match state shown={noMatchShown}, sort box={sorter}");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(wrong.Count == 0,
            "Coins ok: coins filter by spendable, frozen or maturing and sort by amount or age, the summary stays whole, and a filter that hides every coin says so.",
            "Coins filter: " + string.Join("; ", wrong));
    }

    private static List<TransferEntry> ManyTransfers(int count)
    {
        long now = SampleEpoch;
        return Enumerable.Range(0, count).Select(i => new TransferEntry
        {
            TxId = SampleTxId(10_000 + i), Type = i % 3 == 0 ? "out" : "in", Amount = 1_000_000_000UL * (ulong)(i + 1), Fee = i % 3 == 0 ? 30_000_000UL : 0,
            Height = 1_700_000UL + (ulong)i, Timestamp = (ulong)(now - (count - i) * 120L),
        }).ToList();
    }

    /// <summary>Returns how many rows of a list are built, counted by the buttons with this automation id, one per row.</summary>
    private static int BuiltRows(Window window, string listId, string buttonId) =>
        Find<ItemsControl>(window, listId).GetVisualDescendants().OfType<Button>()
            .Count(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == buttonId);

    /// <summary>Checks that a short list is a plain list, with every row built so Tab passes through them all, while a long one
    /// (history, coins, addresses) builds only the rows in view and reaches the rest by scrolling, with the keys as well.</summary>
    private static void CheckLongListsDrawOnlyWhatShows()
    {
        var wrong = new List<string>();

        // In History, 150 rows make a plain list and 151 a long one.
        WalletViewModel history = Wallet();
        history.SetHistory(ManyTransfers(150));
        Window window = ShowWallet(history);
        try
        {
            SelectTab(window, 2);
            Settle();
            ItemsControl list = Find<ItemsControl>(window, "History.List");
            int plain = BuiltRows(window, "History.List", "History.Details");
            bool plainMode = !list.Classes.Contains("long") && plain == 150;
            if (!plainMode)
            {
                wrong.Add($"150 rows: long={list.Classes.Contains("long")}, built {plain}");
            }

            history.SetHistory(ManyTransfers(600));
            Settle();
            int built = BuiltRows(window, "History.List", "History.Details");
            bool longMode = list.Classes.Contains("long") && built is > 0 and < 60;
            if (!longMode)
            {
                wrong.Add($"600 rows: long={list.Classes.Contains("long")}, built {built}");
            }

            // Rebuilding a long list (a block arrives, the filter changes) empties and refills it. It stays long throughout
            // and never becomes a plain list for a moment, which would build rows one by one.
            int flips = 0;
            ((System.Collections.Specialized.INotifyCollectionChanged)list.Classes).CollectionChanged += (_, e) =>
            {
                flips += e.OldItems?.Contains("long") == true ? 1 : 0;
            };
            history.SetHistory(ManyTransfers(600));
            Settle();
            if (flips != 0 || !list.Classes.Contains("long"))
            {
                wrong.Add($"a rebuild turned the long list plain {flips} time(s)");
            }

            // Rows further down arrive by scrolling, both with the offset of the mouse wheel and with the keys from the button of a row.
            ScrollViewer? viewer = list.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(v => v.Name == "PART_ScrollViewer");
            Button first = list.GetVisualDescendants().OfType<Button>().First(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "History.Details");
            if (viewer is null)
            {
                wrong.Add("the history list scrolls on its own: no");
            }
            else
            {
                first.Focus();
                Settle();
                double before = viewer.Offset.Y;
                for (int i = 0; i < 4; i++)
                {
                    Press(window, Avalonia.Input.PhysicalKey.PageDown);
                }

                bool keysScroll = viewer.Offset.Y > before + 100;
                viewer.Offset = new Vector(0, viewer.Extent.Height);
                Settle();
                Settle();
                bool endReached = list.ContainerFromItem(history.History[^1]) is not null && list.ContainerFromItem(history.History[0]) is null;
                if (!keysScroll || !endReached)
                {
                    wrong.Add($"keys scrolled {viewer.Offset.Y:0} from {before:0}: {keysScroll}; last row built, first not: {endReached}");
                }
            }

            // Back to a short list, every row is built again.
            history.SetHistory(ManyTransfers(40));
            Settle();
            bool backToPlain = !list.Classes.Contains("long") && BuiltRows(window, "History.List", "History.Details") == 40;
            if (!backToPlain)
            {
                wrong.Add($"40 rows again: long={list.Classes.Contains("long")}");
            }
        }
        finally
        {
            window.Close();
        }

        // Coins.
        WalletViewModel coins = Wallet();
        coins.SetCoins(Enumerable.Range(0, 400).Select(i => new OwnedOutput
        {
            Amount = 1_000_000_000UL * (ulong)(i + 1), KeyImage = SampleKeyImage(100 + i), TxHash = SampleTxId(20_000 + i), BlockHeight = 1_600_000UL + (ulong)i, Unlocked = true,
        }).ToList());
        Window coinWindow = ShowWallet(coins);
        try
        {
            SelectTab(coinWindow, 5);
            Settle();
            int built = BuiltRows(coinWindow, "Coins.List", "Coins.CopyTxId");
            if (!Find<ItemsControl>(coinWindow, "Coins.List").Classes.Contains("long") || built is 0 or >= 60)
            {
                wrong.Add($"400 coins: built {built}");
            }
        }
        finally
        {
            coinWindow.Close();
        }

        // The address list stops at its own height and scrolls inside it, and a new subaddress is still brought into view.
        WalletViewModel receive = Wallet();
        for (uint i = 4; i < 200; i++)
        {
            receive.Addresses.Add(new AddressRow(0, i, SampleAddress('7', 500 + (int)i), string.Empty, used: false));
        }

        var page = new MainWindow { DataContext = new MainWindowViewModel(receive), Width = 1080, Height = 560 };
        page.Show();
        Settle();
        try
        {
            SelectTab(page, 0);
            Settle();
            ItemsControl list = Find<ItemsControl>(page, "Receive.Addresses");
            int built = BuiltRows(page, "Receive.Addresses", "Receive.CopyRow");
            bool capped = list.Classes.Contains("long") && list.Bounds.Height <= 440.5 && built is > 0 and < 30;
            ScrollViewer outer = list.GetVisualAncestors().OfType<ScrollViewer>().First();
            outer.Offset = new Vector(0, 0);
            Settle();
            AddressRow last = receive.Addresses[^1];
            receive.AddressCreated(last.Address, null);
            Settle();
            Settle();
            Control? row = list.ContainerFromItem(last);
            ScrollViewer? inner = list.GetVisualDescendants().OfType<ScrollViewer>().FirstOrDefault(v => v.Name == "PART_ScrollViewer");
            bool revealed = row is not null && InView(row, outer) && inner is { Offset.Y: > 0 };
            if (!capped || !revealed)
            {
                wrong.Add($"addresses: capped={capped} (built {built}, {list.Bounds.Height:0} px), new row in view of the page and the list={revealed}");
            }
        }
        finally
        {
            page.Close();
        }

        Expect(wrong.Count == 0,
            "Long lists ok: short lists are plain; history, coins and addresses of hundreds of rows build only the rows in view, reached by scrolling and the keys, and a new subaddress is brought into view.",
            "Long lists: " + string.Join("; ", wrong));
    }
}
