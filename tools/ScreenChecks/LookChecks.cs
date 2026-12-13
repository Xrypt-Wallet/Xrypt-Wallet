using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the History rows (two lines by default, the ledger as a setting), the disabled field and primary
/// styles, the digits of the number fields, the onion of the route badge and the text contrast on every kind of pane.</summary>
internal static partial class Program
{
    private static void CheckRowsStylesAndContrast(string outDir)
    {
        CheckHistoryTwoLineRows(outDir);
        CheckHistoryDetailedSetting(outDir);
        CheckHistoryFitsAtMinWidth(outDir);
        CheckDisabledFieldsAndPrimary(outDir);
        CheckNumberFieldDigitsCentered();
        CheckOnionFollowsTheBadge();
        CheckConfirmUnitsAndCaption(outDir);
        CheckContrast();
    }

    private static TransferEntry LookEntry(string type, decimal xmr, ulong height, int txSeed) => new()
    {
        TxId = SampleTxId(txSeed),
        Type = type,
        Amount = (ulong)(xmr * 1_000_000_000_000m),
        Fee = type == "out" ? 30_660_000UL : 0UL,
        Height = height,
        Timestamp = (ulong)SampleEpoch,
    };

    /// <summary>Checks the default two-line History rows. Each has a round mark (a green ring with an arrow down to the
    /// left for incoming money, an arc ring with an arrow up to the right for outgoing), what happened and with whom, then
    /// when, the note and "n/10 confirmations" while under 10. The amount sits in mono on the right, with + and green for
    /// incoming and the minus for outgoing, masked by the eye. There are no ledger column heads, and the details still open.</summary>
    private static void CheckHistoryTwoLineRows(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = Wallet();
            ulong h = vm.Height;
            vm.SetHistory(
            [
                LookEntry("in", 1.5m, h - 3, 61),
                LookEntry("out", 0.75m, h - 12, 62),
                LookEntry("in", 2m, h - 40, 63),
            ]);
            Window window = ShowWallet(vm);
            try
            {
                SelectTab(window, 2);
                Settle();
                if (vm.HistoryDetailed || FindIn<Control>(window, "History.Columns") is { IsEffectivelyVisible: true })
                {
                    failed.Add($"{theme}: the ledger shows by default");
                }

                Border[] marks = window.GetVisualDescendants().OfType<Border>()
                    .Where(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "History.Direction" && b.IsEffectivelyVisible).ToArray();
                TextBlock[] details = window.GetVisualDescendants().OfType<TextBlock>()
                    .Where(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "History.Detail" && t.IsEffectivelyVisible).ToArray();
                TextBlock[] amounts = window.GetVisualDescendants().OfType<TextBlock>()
                    .Where(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "History.RowAmount" && t.IsEffectivelyVisible).ToArray();
                if (marks.Length != 3 || details.Length != 3 || amounts.Length != 3)
                {
                    failed.Add($"{theme}: {marks.Length} marks, {details.Length} second lines, {amounts.Length} amounts for 3 rows");
                    continue;
                }

                Color success = ThemeColor(window, "SuccessBrush");
                Color accent = ThemeColor(window, "AccentBrush");
                bool IconIs(Border mark, string geometry) => mark.GetVisualDescendants().OfType<Icon>()
                    .Any(i => i.IsEffectivelyVisible && ReferenceEquals(i.Data, window.FindResource(geometry)));
                if (!marks[0].Classes.Contains("incoming") || ColorOf(marks[0].BorderBrush) != success || !IconIs(marks[0], "IconArrowDownLeft")
                    || marks[1].Classes.Contains("incoming") || ColorOf(marks[1].BorderBrush) != accent || !IconIs(marks[1], "IconArrowUpRight"))
                {
                    failed.Add($"{theme}: marks: in {ColorOf(marks[0].BorderBrush)} down-left={IconIs(marks[0], "IconArrowDownLeft")}, out {ColorOf(marks[1].BorderBrush)} up-right={IconIs(marks[1], "IconArrowUpRight")}");
                }

                string[] lines = details.Select(d => d.Text ?? string.Empty).ToArray();
                if (!lines[0].EndsWith("3/10 confirmations", StringComparison.Ordinal) || lines[1].Contains("confirmations", StringComparison.Ordinal)
                    || lines[2].Contains("confirmations", StringComparison.Ordinal) || !lines[1].Contains("2025", StringComparison.Ordinal))
                {
                    failed.Add($"{theme}: second lines [{string.Join(" | ", lines)}]");
                }

                string minus = ((char)0x2212).ToString();
                if (amounts[0].Text != "+1.5 XMR" || ColorOf(amounts[0].Foreground) != success || amounts[1].Text != minus + "0.75 XMR"
                    || ColorOf(amounts[1].Foreground) == success || amounts[0].FontFamily != (FontFamily)window.FindResource("MonoFont")!
                    || BoxIn(amounts[0], window).Right < BoxIn(amounts[1], window).Right - 0.5 || BoxIn(amounts[1], window).Right < BoxIn(amounts[0], window).Right - 0.5)
                {
                    failed.Add($"{theme}: amounts '{amounts[0].Text}' {ColorOf(amounts[0].Foreground)}, '{amounts[1].Text}' {ColorOf(amounts[1].Foreground)}");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-history-rows" : "wallet-history-rows-light");

                // A note joins the second line, and the details still open under the row.
                vm.History[1].Note = "Rent, March";
                vm.ToggleRowCommand.Execute(vm.History[1]);
                Settle();
                string withNote = vm.History[1].Detail;
                if (!withNote.Contains(" " + (char)0xB7 + " Rent, March", StringComparison.Ordinal) || FindIn<TextBlock>(window, "History.Amount") is not { IsEffectivelyVisible: true })
                {
                    failed.Add($"{theme}: note line '{withNote}', details open={FindIn<TextBlock>(window, "History.Amount")?.IsEffectivelyVisible}");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-history-rows-open" : "wallet-history-rows-open-light");

                // The eye masks the amounts.
                vm.HideBalances = true;
                Settle();
                TextBlock masked = window.GetVisualDescendants().OfType<TextBlock>()
                    .First(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "History.RowAmount" && t.IsEffectivelyVisible);
                if ((masked.Text ?? string.Empty).Any(char.IsDigit))
                {
                    failed.Add($"{theme}: hidden amount shows '{masked.Text}'");
                }

                vm.HideBalances = false;
            }
            finally
            {
                window.Close();
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        Expect(failed.Count == 0,
            "History rows ok: two lines by default with a green down-left ring for incoming and an arc up-right ring for outgoing, \"n/10 confirmations\" below 10 alone, the note on the second line, mono amounts on the right (+ and green incoming) masked by the eye, and the details still open, in both themes.",
            "History rows: " + string.Join("; ", failed));
    }

    /// <summary>Checks the ledger choice ("Detailed history") under Appearance in Settings. It is off by default, saved in
    /// settings.json with the other choices, and an open wallet switches to it and back when Settings is saved.</summary>
    private static void CheckHistoryDetailedSetting(string outDir)
    {
        var failed = new List<string>();
        AppSettings settings = AppServices.Instance.Settings;
        bool saved = settings.HistoryDetailed;
        WalletViewModel wallet = Wallet();
        Window walletWindow = ShowWallet(wallet);
        try
        {
            SelectTab(walletWindow, 2);
            Settle();
            var vm = new SettingsViewModel { Section = SettingsSection.Appearance };
            Window window = ShowSettings(vm);
            try
            {
                ToggleSwitch? toggle = SettingsPart<ToggleSwitch>(window, "Settings.HistoryDetailed");
                if (toggle is null || toggle.IsChecked == true || !toggle.IsEffectivelyVisible)
                {
                    failed.Add($"the switch is missing or on by default ({toggle?.IsChecked})");
                }
                else if (Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(toggle).GetName() != "Detailed history")
                {
                    failed.Add("the switch is not announced as 'Detailed history'");
                }

                vm.HistoryDetailed = true;
                Pump(100);
                if (!vm.IsDirty || !vm.AppearanceDirty || settings.HistoryDetailed)
                {
                    failed.Add($"switched on: dirty={vm.IsDirty}, appearance dirty={vm.AppearanceDirty}, saved before Save={settings.HistoryDetailed}");
                }

                toggle?.BringIntoView();
                Settle();
                SaveShot(window, outDir, "settings-history-detailed");
                Run(vm.SaveCommand.ExecuteAsync(null));
                Pump(200);
                string file = Path.Combine(Path.GetTempPath(), "xrt-look-" + Guid.NewGuid().ToString("N") + ".json");
                settings.Save(file);
                bool inFile = File.ReadAllText(file).Contains("\"HistoryDetailed\": true", StringComparison.Ordinal);
                File.Delete(file);
                if (!settings.HistoryDetailed || vm.IsDirty || !inFile)
                {
                    failed.Add($"after Save: setting={settings.HistoryDetailed}, dirty={vm.IsDirty}, in settings.json={inFile}");
                }
            }
            finally
            {
                window.Close();
            }

            Settle();
            if (!wallet.HistoryDetailed || walletWindow.GetVisualDescendants().OfType<TextBlock>().All(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) != "History.Outgoing")
                || FindIn<Control>(walletWindow, "History.Columns") is not { IsEffectivelyVisible: true })
            {
                failed.Add($"the open wallet did not switch to the ledger (detailed={wallet.HistoryDetailed})");
            }

            SaveShot(walletWindow, outDir, "wallet-history-detailed");
            settings.HistoryDetailed = false;
            AppServices.Instance.RaiseHistoryLayoutChanged();
            Settle();
            if (wallet.HistoryDetailed || FindIn<Control>(walletWindow, "History.Columns") is { IsEffectivelyVisible: true }
                || FindIn<Control>(walletWindow, "History.Direction") is not { IsEffectivelyVisible: true })
            {
                failed.Add("the wallet did not go back to the two-line rows");
            }
        }
        finally
        {
            walletWindow.Close();
            settings.HistoryDetailed = saved;
            AppServices.Instance.SaveSettings();
        }

        Expect(failed.Count == 0,
            "Detailed history ok: the switch under Appearance is off by default, waits for Save, is saved in settings.json, and an open wallet changes layout when it is saved.",
            "Detailed history: " + string.Join("; ", failed));
    }

    /// <summary>Checks that nothing in a History row is cut at the narrowest window (900 px), in both layouts and both themes.
    /// The two-line rows keep the title and the amount whole, ending a long name or second line in an ellipsis. The ledger
    /// trims nothing (title, label chips, the sample notes, figures), shows every label chip, and moves what does not fit
    /// beside the title to a second line inside its cell.</summary>
    private static void CheckHistoryFitsAtMinWidth(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            foreach (bool detailed in new[] { false, true })
            {
                WalletViewModel vm = Wallet();
                vm.HistoryDetailed = detailed;
                int chips = vm.History.Sum(r => r.Labels.Count);
                var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 900, Height = 760 };
                window.Show();
                Settle();
                try
                {
                    SelectTab(window, 2);
                    Settle();
                    ItemsControl list = FindIn<ItemsControl>(window, "History.List")!;
                    Rect listBox = BoxIn(list, window);
                    foreach (TextBlock t in list.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible && t.Bounds.Width > 0))
                    {
                        Rect box = BoxIn(t, window);
                        string id = Avalonia.Automation.AutomationProperties.GetAutomationId(t) ?? string.Empty;
                        bool mayTrim = !detailed && id is "History.Who" or "History.Detail";
                        if ((Trimmed(t) && !mayTrim) || box.Right > listBox.Right + 0.5)
                        {
                            failed.Add($"{theme} {(detailed ? "ledger" : "rows")}: '{t.Text}' trimmed={Trimmed(t)}, ends {box.Right:F0} of {listBox.Right:F0}");
                        }
                    }

                    if (detailed)
                    {
                        Control[] cells = list.GetVisualDescendants().OfType<Control>()
                            .Where(c => Avalonia.Automation.AutomationProperties.GetAutomationId(c) == "History.LabelsCell" && c.IsEffectivelyVisible).ToArray();
                        int shown = 0;
                        foreach (Control cell in cells)
                        {
                            Control column = (Control)cell.GetVisualParent()!;
                            foreach (Border chip in cell.GetVisualDescendants().OfType<Border>().Where(b => b.Classes.Contains("labelChip") && b.IsEffectivelyVisible))
                            {
                                shown++;
                                Rect chipBox = BoxIn(chip, cell);
                                if (chipBox.Right > cell.Bounds.Width + 0.5 || chipBox.Bottom > cell.Bounds.Height + 0.5)
                                {
                                    failed.Add($"{theme} ledger: a chip ends at {chipBox.Right:F0},{chipBox.Bottom:F0} of a cell {cell.Bounds.Width:F0}x{cell.Bounds.Height:F0}");
                                }
                            }

                            if (BoxIn(cell, column).Right > column.Bounds.Width + 0.5 || BoxIn(cell, column).Height > column.Bounds.Height + 0.5)
                            {
                                failed.Add($"{theme} ledger: a labels cell overflows its row");
                            }
                        }

                        if (shown != chips)
                        {
                            failed.Add($"{theme} ledger: {shown} of {chips} label chips shown");
                        }
                    }

                    SaveShot(window, outDir, $"wallet-history-{(detailed ? "detailed" : "rows")}-900{(theme == AppTheme.Light ? "-light" : string.Empty)}");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        Expect(failed.Count == 0,
            "History at 900 px ok: in both layouts and themes nothing is cut; the ledger shows every label chip and puts what does not fit beside the title on a second line, whole; the two-line rows end a long name or second line in an ellipsis.",
            "History at 900 px: " + string.Join("; ", failed));
    }

    /// <summary>Checks the Send tab of a watch-only wallet in both themes. Its disabled fields and drop-downs keep the glass
    /// look (the disabled brushes of the theme instead of the gray of Fluent), and its disabled primary is a glass button
    /// with haze text at full opacity, which keeps the text readable.</summary>
    private static void CheckDisabledFieldsAndPrimary(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            Window window = ShowWallet((WalletViewModel)WalletWatchOnly());
            try
            {
                SelectTab(window, 1);
                Settle();
                TextBox field = window.GetVisualDescendants().OfType<TextBox>().First(t => !t.IsEffectivelyEnabled && t.IsEffectivelyVisible);
                Border well = field.GetVisualDescendants().OfType<Border>().First(b => b.Name == "PART_BorderElement");
                if (ColorOf(well.Background) != ThemeColor(window, "TextControlBackgroundDisabled") || ColorOf(well.BorderBrush) != ThemeColor(window, "TextControlBorderBrushDisabled"))
                {
                    failed.Add($"{theme}: disabled field {ColorOf(well.Background)}/{ColorOf(well.BorderBrush)}");
                }

                ComboBox box = window.GetVisualDescendants().OfType<ComboBox>().FirstOrDefault(c => !c.IsEffectivelyEnabled && c.IsEffectivelyVisible)!;
                Border? boxWell = box?.GetVisualDescendants().OfType<Border>().FirstOrDefault(b => b.Name == "Background");
                if (box is null || ColorOf(boxWell?.Background) != ThemeColor(window, "ComboBoxBackgroundDisabled"))
                {
                    failed.Add($"{theme}: disabled drop-down {ColorOf(boxWell?.Background)}");
                }

                Button primary = window.GetVisualDescendants().OfType<Button>().First(b => b.Classes.Contains("accent") && !b.IsEffectivelyEnabled && b.IsEffectivelyVisible);
                ContentPresenter face = primary.GetVisualDescendants().OfType<ContentPresenter>().First(p => p.Name == "PART_ContentPresenter");
                TextBlock label = primary.GetVisualDescendants().OfType<TextBlock>().First();
                if (face.Opacity < 0.99 || ColorOf(face.Background) != ThemeColor(window, "SurfaceAlt") || ColorOf(label.Foreground) != ThemeColor(window, "TextTertiary"))
                {
                    failed.Add($"{theme}: disabled primary opacity {face.Opacity}, face {ColorOf(face.Background)}, label {ColorOf(label.Foreground)}");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-watch-only-disabled" : "wallet-watch-only-disabled-light");
            }
            finally
            {
                window.Close();
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        Expect(failed.Count == 0,
            "Disabled styles ok: the fields and drop-downs of a watch-only wallet keep the glass look, and its primary is a glass button with haze text at full opacity, in both themes.",
            "Disabled styles: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the digits of every number field on Settings sit in the middle of the value box both ways, in
    /// both themes, at the height the fields had before. The presenter of the digits must hug its text, since a presenter
    /// stretched to the box draws its text at the top while its own bounds stay centered; the text it draws is then
    /// measured against the center of the value box (the field left of the spin buttons) within 2 px.</summary>
    private static void CheckNumberFieldDigitsCentered()
    {
        var failed = new List<string>();
        var report = new List<string>();
        try
        {
            foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
            {
                AppTheme.Apply(theme);
                var vm = new SettingsViewModel { Section = SettingsSection.Security };
                Window window = ShowContent(new SettingsView { DataContext = vm });
                try
                {
                    // The count field shows only with automatic destroy on; it is shown here without the question.
                    if (FindIn<NumericUpDown>(window, "Settings.Lockout.DestroyCount")?.GetVisualAncestors().OfType<Grid>().FirstOrDefault() is { } countRow)
                    {
                        countRow.IsVisible = true;
                        Settle();
                    }

                    foreach (string id in new[] { "Settings.AutoLock", "Settings.AutoRefresh", "Settings.Lockout.DestroyCount" })
                    {
                        NumericUpDown? field = FindIn<NumericUpDown>(window, id);
                        TextBox? box = field?.GetVisualDescendants().OfType<TextBox>().FirstOrDefault(t => t.Name == "PART_TextBox");
                        TextPresenter? digits = box?.GetVisualDescendants().OfType<TextPresenter>().FirstOrDefault();
                        if (field is null || box is null || digits is null || !field.IsEffectivelyVisible || string.IsNullOrEmpty(digits.Text))
                        {
                            failed.Add($"{theme} {id}: not on screen");
                            continue;
                        }

                        Rect boxAt = BoxIn(box, window);
                        Rect at = BoxIn(digits, window);
                        Rect drawn = digits.TextLayout.HitTestTextRange(0, digits.Text.Length)
                            .Aggregate(default(Rect), (all, r) => all == default ? r : all.Union(r))
                            .Translate(new Vector(at.X, at.Y));
                        double dx = drawn.Center.X - boxAt.Center.X;
                        double dy = drawn.Center.Y - boxAt.Center.Y;
                        double fieldHeight = field.Bounds.Height;
                        report.Add($"{theme} {id} dx={dx:+0.0;-0.0} dy={dy:+0.0;-0.0} h={fieldHeight:0}");
                        if (at.Height > digits.TextLayout.Height + 1.5)
                        {
                            failed.Add($"{theme} {id}: the digits are drawn at the top of a presenter {at.Height:0.0} px tall for {digits.TextLayout.Height:0.0} px of text");
                        }

                        if (Math.Abs(dx) > 2 || Math.Abs(dy) > 2)
                        {
                            failed.Add($"{theme} {id}: the digits sit {dx:+0.0;-0.0} px across and {dy:+0.0;-0.0} px down from the middle of the box");
                        }

                        if (Math.Abs(fieldHeight - 44) > 0.5)
                        {
                            failed.Add($"{theme} {id}: the field is {fieldHeight:0.0} px tall, not 44");
                        }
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
            "Number fields ok: the digits of Auto-lock, Refresh and the destroy count are centered both ways in their boxes, in both themes (" + string.Join(", ", report) + ").",
            "Number field digits: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the onion in the route badge takes the color of the badge, green while Tor is up and amber while
    /// it reconnects.</summary>
    private static void CheckOnionFollowsTheBadge()
    {
        var failed = new List<string>();
        foreach (bool up in new[] { true, false })
        {
            WalletViewModel vm = Wallet();
            vm.ShowRouteForPreview("Tor", torUp: up);
            Window window = ShowWallet(vm);
            try
            {
                Icon onion = FindIn<Icon>(window, "Wallet.RouteOnion")!;
                TextBlock text = FindIn<TextBlock>(window, "Wallet.RouteText")!;
                Color want = ThemeColor(window, up ? "SuccessBrush" : "WarningBrush");
                if (!onion.IsEffectivelyVisible || ColorOf(onion.Foreground) != want || ColorOf(text.Foreground) != want)
                {
                    failed.Add($"Tor {(up ? "up" : "reconnecting")}: onion {ColorOf(onion.Foreground)}, text {ColorOf(text.Foreground)}, want {want}");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(failed.Count == 0,
            "Route badge ok: the onion follows the badge, green while Tor is up and amber while it reconnects.",
            "Route badge onion: " + string.Join("; ", failed));
    }

    /// <summary>Checks that the figures of the review line up on both their decimal points and their unit, so "XMR" does not
    /// shift with the room a shorter figure leaves, that each reads out as the amount itself, and that the caption under
    /// Send now leaves no word alone on a line.</summary>
    private static void CheckConfirmUnitsAndCaption(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            WalletViewModel vm = (WalletViewModel)WalletSendConfirm();
            Window window = ShowWallet(vm);
            try
            {
                double[] units = new[] { "SendConfirm.Amount", "SendConfirm.Fee", "SendConfirm.Total" }.Select(id =>
                {
                    TextBlock t = Find<TextBlock>(window, id);
                    return BoxIn(t, window).Left + t.TextLayout.HitTestTextPosition((t.Text ?? string.Empty).LastIndexOf("XMR", StringComparison.Ordinal)).X;
                }).ToArray();
                if (units.Max() - units.Min() > 1.01)
                {
                    failed.Add($"{theme}: units at {string.Join(", ", units.Select(u => u.ToString("0.0")))}");
                }

                string name = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(Find<TextBlock>(window, "SendConfirm.Amount")).GetName();
                if (name != "Amount: 0.25 XMR")
                {
                    failed.Add($"{theme}: the amount reads as '{name}'");
                }

                TextBlock hint = Find<TextBlock>(window, "SendConfirm.Hint");
                string[] lines = hint.TextLayout.TextLines.Select(l => (hint.Inlines?.Text ?? string.Empty).Substring(l.FirstTextSourceIndex, Math.Min(l.Length, Math.Max(0, (hint.Inlines?.Text ?? string.Empty).Length - l.FirstTextSourceIndex))).Trim()).ToArray();
                if (lines.Any(l => l.Length > 0 && !l.Contains(' ')))
                {
                    failed.Add($"{theme}: the caption leaves a word alone: [{string.Join(" | ", lines)}]");
                }

                SaveShot(window, outDir, theme == AppTheme.Dark ? "wallet-send-confirm-units" : "wallet-send-confirm-units-light");
            }
            finally
            {
                window.Close();
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        Expect(failed.Count == 0,
            "Review units ok: \"XMR\" lines up through the amount, fee and total, each reads out as the amount itself, and the caption under Send now leaves no word alone, in both themes.",
            "Review units: " + string.Join("; ", failed));
    }

    // Contrast helpers.

    private static double Luminance(Color c)
    {
        static double Channel(byte v)
        {
            double s = v / 255.0;
            return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
        }

        return (0.2126 * Channel(c.R)) + (0.7152 * Channel(c.G)) + (0.0722 * Channel(c.B));
    }

    private static double Ratio(Color a, Color b)
    {
        double x = Luminance(a), y = Luminance(b);
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }

    private static Color Over(Color top, double opacity, Color under)
    {
        double a = top.A / 255.0 * opacity;
        return Color.FromRgb((byte)Math.Round((top.R * a) + (under.R * (1 - a))), (byte)Math.Round((top.G * a) + (under.G * (1 - a))), (byte)Math.Round((top.B * a) + (under.B * (1 - a))));
    }

    /// <summary>Measures the contrast of a text against what is drawn behind it. The text is hidden, the frame rendered and
    /// every pixel of its box read, with the text color (its own alpha and the opacity of its ancestors) laid over each.
    /// Returns the 5th percentile, the worst a reader meets past a stray dot of the backdrop, and the minimum.</summary>
    private static (double P5, double Min) MeasuredContrast(Window window, TextBlock text)
    {
        Color fg = ColorOf(text.Foreground) ?? Colors.White;
        double opacity = text.GetSelfAndVisualAncestors().OfType<Visual>().Aggregate(1.0, (o, v) => o * v.Opacity);
        double saved = text.Opacity;
        text.Opacity = 0;
        for (int i = 0; i < 3; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }

        var ratios = new List<double>();
        using (var frame = window.CaptureRenderedFrame()!)
        using (var buffer = frame.Lock())
        {
            bool bgra = buffer.Format == PixelFormats.Bgra8888;
            Rect box = BoxIn(text, window).Intersect(new Rect(0, 0, buffer.Size.Width, buffer.Size.Height));
            var row = new byte[buffer.Size.Width * 4];
            for (int y = (int)box.Top; y < (int)box.Bottom; y++)
            {
                System.Runtime.InteropServices.Marshal.Copy(buffer.Address + (y * buffer.RowBytes), row, 0, row.Length);
                for (int x = (int)box.Left; x < (int)box.Right; x++)
                {
                    int i = x * 4;
                    Color under = bgra ? Color.FromRgb(row[i + 2], row[i + 1], row[i]) : Color.FromRgb(row[i], row[i + 1], row[i + 2]);
                    ratios.Add(Ratio(Over(fg, opacity, under), under));
                }
            }
        }

        text.Opacity = saved;
        Dispatcher.UIThread.RunJobs();
        if (ratios.Count == 0)
        {
            return (0, 0);
        }

        ratios.Sort();
        return (ratios[(int)(ratios.Count * 0.05)], ratios[0]);
    }

    private static TextBlock? TextSaying(Visual root, string words) =>
        root.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.IsEffectivelyVisible && t.Bounds.Width > 0
            && (t.Text ?? t.Inlines?.Text ?? string.Empty).StartsWith(words, StringComparison.Ordinal));

    /// <summary>Checks text contrast on every kind of pane in every theme, measured over the backdrop as drawn with its
    /// wisps: 4.5:1 for body text and 3:1 for large text, and 3:1 against the pane for the outlines that define a control
    /// (the edge of a field, the focus ring, the edge of the chosen chip). Every measure is printed.</summary>
    private static void CheckContrast()
    {
        var failed = new List<string>();
        var report = new List<string>();
        foreach (string theme in AllThemes)
        {
            AppTheme.Apply(theme);
            void Measure(Window window, string what, TextBlock? text, double need)
            {
                if (text is null)
                {
                    failed.Add($"{theme} {what}: not found");
                    return;
                }

                (double p5, double min) = MeasuredContrast(window, text);
                report.Add($"{theme} {what}: {p5:0.00} (min {min:0.00})");
                if (p5 < need)
                {
                    failed.Add($"{theme} {what}: {p5:0.00}:1, needs {need}:1");
                }
            }

            // The wallet, covering the header card, pills, tabs, the History rows over the wisps, chips, fields and buttons on Send.
            WalletViewModel vm = Wallet();
            Window w = ShowWallet(vm);
            try
            {
                Measure(w, "header label (secondary on a pane)", TextSaying(w, "BALANCE"), 4.5);
                Measure(w, "sync line (secondary mono)", FindIn<TextBlock>(w, "Wallet.SyncText"), 4.5);
                Measure(w, "spendable pill", FindIn<TextBlock>(w, "Wallet.Spendable"), 4.5);
                Measure(w, "maturing pill", FindIn<TextBlock>(w, "Wallet.Maturing"), 4.5);
                Measure(w, "network pill", TextSaying(FindIn<Control>(w, "Wallet.NetworkBadge")!, "Stagenet"), 4.5);
                Measure(w, "route pill", FindIn<TextBlock>(w, "Wallet.RouteText"), 4.5);
                SelectTab(w, 2);
                Settle();
                Measure(w, "selected tab (ink on arc)", w.GetVisualDescendants().OfType<TabItem>().First(t => t.IsSelected).GetVisualDescendants().OfType<TextBlock>().First(), 4.5);
                Measure(w, "tab (secondary)", w.GetVisualDescendants().OfType<TabItem>().First(t => !t.IsSelected).GetVisualDescendants().OfType<TextBlock>().First(), 4.5);
                Measure(w, "selected filter chip", w.GetVisualDescendants().OfType<RadioButton>().First(r => r.Classes.Contains("chip") && r.IsChecked == true).GetVisualDescendants().OfType<TextBlock>().First(), 4.5);
                Measure(w, "filter chip", w.GetVisualDescendants().OfType<RadioButton>().First(r => r.Classes.Contains("chip") && r.IsChecked != true).GetVisualDescendants().OfType<TextBlock>().First(), 4.5);
                TextBlock search = FindIn<TextBox>(w, "History.Search")!.GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "PART_Placeholder");
                Measure(w, "field hint (placeholder)", search, 4.5);
                foreach ((TextBlock t, int i) in w.GetVisualDescendants().OfType<TextBlock>()
                             .Where(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "History.Detail" && t.IsEffectivelyVisible).Select((t, i) => (t, i)))
                {
                    Measure(w, $"history row {i + 1} second line (tertiary over the wisps)", t, 4.5);
                }

                foreach ((TextBlock t, int i) in w.GetVisualDescendants().OfType<TextBlock>()
                             .Where(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "History.Who" && t.IsEffectivelyVisible).Select((t, i) => (t, i)))
                {
                    Measure(w, $"history row {i + 1} name (secondary)", t, 4.5);
                }

                Measure(w, "history amount in (green mono)", w.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Classes.Contains("incoming") && t.IsEffectivelyVisible), 4.5);
                SelectTab(w, 1);
                Settle();
                Measure(w, "primary button (ink on arc)", TextSaying(w, "Review & send"), 4.5);
                Measure(w, "glass button", TextSaying(w, "Send max"), 4.5);
                Measure(w, "caption on a pane (tertiary)", TextSaying(w, "You see the exact fee and total"), 4.5);
                Measure(w, "eyebrow on a pane", TextSaying(w, "DESTINATION ADDRESS"), 4.5);
            }
            finally
            {
                w.Close();
            }

            // A watch-only wallet, covering the disabled primary, the hint of the disabled field and the warning callout.
            w = ShowWallet((WalletViewModel)WalletWatchOnly());
            try
            {
                SelectTab(w, 1);
                Settle();
                Measure(w, "disabled primary", TextSaying(w, "Review & send"), 4.5);
                Measure(w, "disabled field hint", w.GetVisualDescendants().OfType<TextBox>().First(t => !t.IsEffectivelyEnabled && t.IsEffectivelyVisible)
                    .GetVisualDescendants().OfType<TextBlock>().First(t => t.Name == "PART_Placeholder"), 4.5);
                Measure(w, "warning callout", TextSaying(w, "This wallet is watch-only"), 4.5);
            }
            finally
            {
                w.Close();
            }

            // The review sheet, covering an inset box on an opaque sheet, its caption, the callout and the hint under Send now.
            w = ShowWallet((WalletViewModel)WalletSendConfirm());
            try
            {
                Measure(w, "inset label (secondary)", TextSaying(w, "Network fee"), 4.5);
                Measure(w, "inset caption (tertiary)", TextSaying(w, "The fee is part of the signed"), 4.5);
                Measure(w, "inset eyebrow", TextSaying(w, "RECIPIENT"), 4.5);
                Measure(w, "sheet caption (tertiary)", FindIn<TextBlock>(w, "SendConfirm.Hint"), 4.5);
            }
            finally
            {
                w.Close();
            }

            // Settings, covering a section card with its captions.
            w = ShowSettings(new SettingsViewModel { Section = SettingsSection.Security });
            try
            {
                Measure(w, "settings section caption (tertiary)", TextSaying(w, "When Xrypt locks"), 4.5);
                Measure(w, "settings rail item", TextSaying(w, "Network & privacy"), 4.5);
                Measure(w, "Save changes with nothing to save (disabled primary)", TextSaying(w, "Save changes"), 4.5);
            }
            finally
            {
                w.Close();
            }

            // The currency value under the amount, muted, and dimmed once its rate is older than 10 minutes.
            using (var rig = new FiatRig())
            {
                AppSettings settings = AppServices.Instance.Settings;
                (settings.FiatRatesEnabled, settings.FiatProvider, settings.FiatCurrency) = (true, "coingecko", "CAD");
                WalletViewModel fiat = FiatWallet("Main Purse");
                w = ShowWallet(fiat);

                // The rate is seeded instead of fetched, and a figure is measured again when the feed lost its rate
                // meanwhile. The feed is the app's own: a profile that locks anywhere in the run resets it, and a wallet
                // an earlier check left running ticks it too, so a fetched rate could be gone before the figure was
                // drawn (seen in CI as a figure with no text, about 1.2:1, and then no dimmed one).
                var rates = new Dictionary<string, decimal> { ["USD"] = 152.31m, ["CAD"] = 209.5m, ["EUR"] = 140.12m, ["GBP"] = 120.07m };
                void MeasureFiat(string what, int ageMinutes, bool dimmed)
                {
                    for (int attempt = 0; attempt < 3; attempt++)
                    {
                        rig.Feed.SeedForCheck("coingecko", rates, rig.Now - Xrypt.Engine.Logging.SteadyClock.DelayTicks(ageMinutes * 60_000));
                        fiat.RefreshFiat();
                        Settle();
                        var seeded = rig.Feed.Latest;
                        TextBlock? text = FindIn<TextBlock>(w, "Wallet.FiatText");
                        if (seeded is null || text is null || string.IsNullOrEmpty(text.Text) || text.Classes.Contains("stale") != dimmed)
                        {
                            continue;
                        }

                        (double p5, double min) = MeasuredContrast(w, text);
                        if (!ReferenceEquals(rig.Feed.Latest, seeded))
                        {
                            continue; // the feed changed while the figure was measured
                        }

                        report.Add($"{theme} {what}: {p5:0.00} (min {min:0.00})");
                        if (p5 < 4.5)
                        {
                            failed.Add($"{theme} {what}: {p5:0.00}:1, needs 4.5:1");
                        }

                        return;
                    }

                    failed.Add($"{theme} {what}: not drawn in three tries, because the rate feed kept losing its rate");
                }

                try
                {
                    MeasureFiat("currency value (muted)", 0, dimmed: false);
                    MeasureFiat("currency value, rate over 10 min (dimmed)", 11, dimmed: true);
                }
                finally
                {
                    w.Close();
                }
            }

            // Outlines, from the colors of the theme over the pane on the plainest part of the backdrop.
            Window probe = ShowContent(new Border());
            try
            {
                Color ground = ThemeColor(probe, "AppBg");
                Color pane = Over(ThemeColor(probe, "Surface"), 1, ground);
                Color fieldFill = Over(ThemeColor(probe, "FieldBg"), 1, pane);
                Color edge = Over(ThemeColor(probe, "FieldBorder"), 1, pane);
                Color focus = Over(ThemeColor(probe, "FieldFocusBrush"), 1, pane);
                Color chipEdge = Over(ThemeColor(probe, "AccentBrush"), 1, pane);
                BoxShadows ring = probe.TryFindResource("FocusRing", probe.ActualThemeVariant, out object? found) && found is BoxShadows b ? b : default;
                Color ringColor = Over(ring[0].Color, 1, pane);
                foreach ((string what, Color c) in new[] { ("field edge", edge), ("focused field edge", focus), ("focus ring", ringColor), ("chosen chip edge", chipEdge) })
                {
                    double r = Math.Min(Ratio(c, pane), Ratio(c, fieldFill));
                    report.Add($"{theme} {what}: {r:0.00}");
                    if (r < 3)
                    {
                        failed.Add($"{theme} {what}: {r:0.00}:1, needs 3:1");
                    }
                }
            }
            finally
            {
                probe.Close();
            }
        }

        AppTheme.Apply(AppTheme.Dark);
        foreach (string line in report)
        {
            Console.WriteLine("  contrast " + line);
        }

        Expect(failed.Count == 0,
            $"Contrast ok: {report.Count} measures in all six themes, text 4.5:1 and more on every pane (rows over the wisps included), outlines 3:1 and more.",
            "Contrast: " + string.Join("; ", failed));
    }
}
