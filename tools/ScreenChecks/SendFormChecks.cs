using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Controls.Presenters;
using Avalonia.Input.Platform;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.App;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the Send tab and the send review.</summary>
internal static partial class Program
{
    private const char Ellipsis = (char)0x2026;

    private static void CheckSendForm(string outDir)
    {
        RunCheck(nameof(CheckSendFormShowsTheAddressWhole), () => CheckSendFormShowsTheAddressWhole(outDir));
        RunCheck(nameof(CheckSendAddressEnds), CheckSendAddressEnds);
        RunCheck(nameof(CheckLookalikeIsShownAgainstTheRealAddress), () => CheckLookalikeIsShownAgainstTheRealAddress(outDir));
        RunCheck(nameof(CheckExtraRecipientsShowNamesAndWarnings), () => CheckExtraRecipientsShowNamesAndWarnings(outDir));
        RunCheck(nameof(CheckConfirmSetsTheRecipientEndsApart), () => CheckConfirmSetsTheRecipientEndsApart(outDir));
        RunCheck(nameof(CheckConfirmAlignsDecimalPoints), () => CheckConfirmAlignsDecimalPoints(outDir));
        RunCheck(nameof(CheckConfirmShowsLookalikeBesideTheRealAddress), () => CheckConfirmShowsLookalikeBesideTheRealAddress(outDir));
    }

    /// <summary>Returns the marked characters of an address block, as the indices of the runs that are underlined (a
    /// difference) or bold (an end).</summary>
    private static HashSet<int> MarkedIndices(AddressText text, Func<Run, bool> marked)
    {
        var found = new HashSet<int>();
        int at = 0;
        foreach (Run run in text.Inlines!.OfType<Run>())
        {
            int length = run.Text?.Length ?? 0;
            if (marked(run))
            {
                for (int i = at; i < at + length; i++)
                {
                    found.Add(i);
                }
            }

            at += length;
        }

        return found;
    }

    private static bool IsUnderlined(Run run) => run.TextDecorations is { Count: > 0 };

    /// <summary>Checks that the destination box shows the whole address. The form fills its card, and what the box cannot hold
    /// on one line it wraps instead of cutting.</summary>
    private static void CheckSendFormShowsTheAddressWhole(string outDir)
    {
        var wrong = new List<string>();
        foreach (double width in new[] { 1080.0, 900.0 })
        {
            WalletViewModel vm = Wallet();
            vm.SendAddress = SampleAddress('5', 11);
            vm.SendAmountText = "0.25";
            var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = width, Height = 760 };
            window.Show();
            Settle();
            try
            {
                SelectTab(window, 1);
                Settle();
                TextBox box = Find<TextBox>(window, "Send.Address");
                TextPresenter presenter = box.GetVisualDescendants().OfType<TextPresenter>().First();
                var natural = new TextBlock { Text = vm.SendAddress, FontFamily = box.FontFamily, FontSize = box.FontSize, FontWeight = box.FontWeight };
                natural.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
                // The text is laid out at its own width and clipped by the scroll viewer of the box, which is the room it has.
                double room = box.GetVisualDescendants().OfType<ScrollViewer>().First(v => v.Name == "PART_ScrollViewer").Bounds.Width;
                bool oneLine = natural.DesiredSize.Width <= room + 0.5;
                bool wraps = presenter.Bounds.Height > natural.DesiredSize.Height * 1.5 && box.TextWrapping == TextWrapping.Wrap;
                if (!oneLine && !wraps)
                {
                    wrong.Add($"{width:0} px: the address needs {natural.DesiredSize.Width:0} px, the box gives {room:0} and does not wrap");
                }

                Button review = Find<Button>(window, "Send.Review");
                Border card = review.GetVisualAncestors().OfType<Border>().First(b => b.Classes.Contains("card"));
                double inner = card.Bounds.Width - card.Padding.Left - card.Padding.Right;
                if (review.Bounds.Width < inner - 4)
                {
                    wrong.Add($"{width:0} px: the form is {review.Bounds.Width:0} px wide in a card {inner:0} px wide inside");
                }

                if (width == 1080.0)
                {
                    SaveShot(window, outDir, "wallet-send-filled");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(wrong.Count == 0,
            "Send form ok: the form fills its card and the destination address shows whole, on one line or wrapped.",
            "Send form: " + string.Join("; ", wrong));
    }

    /// <summary>Checks that the first and last six characters are set apart under the address, so the ends a person compares
    /// are where the eye lands, and that nothing shows while the text is not an address.</summary>
    private static void CheckSendAddressEnds()
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            string address = SampleAddress('5', 11);
            vm.SendAddress = "not an address";
            Settle();
            bool hiddenAtFirst = !(window.GetVisualDescendants().OfType<AddressText>()
                .FirstOrDefault(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "Send.AddressEnds")?.IsEffectivelyVisible ?? false);

            vm.SendAddress = address;
            Settle();
            AddressText ends = Find<AddressText>(window, "Send.AddressEnds");
            string expected = address[..6] + Ellipsis + address[^6..];
            bool text = ends.Inlines!.Text == expected && ends.IsEffectivelyVisible;
            HashSet<int> bold = MarkedIndices(ends, r => r.FontWeight == FontWeight.Bold);
            bool marked = bold.SetEquals(Enumerable.Range(0, 6).Concat(Enumerable.Range(7, 6)));
            Color want = ThemeColor(ends, "IonBrush");
            bool inks = ends.Inlines.OfType<Run>().Where(r => r.FontWeight == FontWeight.Bold).All(r => ColorOf(r.Foreground) == want);

            bool announcedShort = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(ends).GetName() == expected;

            vm.SendAddress = "monero:" + address + "?tx_amount=0.2"; // a payment link carries an address as well
            Settle();
            bool link = ends.Inlines.Text == expected;

            Expect(hiddenAtFirst && text && marked && inks && link && announcedShort,
                "Send ends ok: the first and last six characters of the address are set apart under the box, from a pasted link as well, and nothing shows for text that is not an address.",
                $"Send ends: hidden for no address={hiddenAtFirst}, text={text} ('{ends.Inlines.Text}'), marked={marked}, inks={inks}, link={link}, announced as shown={announcedShort}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that a lookalike of the address of a contact is shown beside that address with the differing characters
    /// marked (in the middle, since the ends match), while the address is still the whole text to select and copy.</summary>
    private static void CheckLookalikeIsShownAgainstTheRealAddress(string outDir)
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            if (window.Clipboard is not { } clipboard)
            {
                Failures.Add("Lookalike comparison: the headless window offers no clipboard to check with.");
                return;
            }

            SelectTab(window, 1);
            ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");
            string fake = Lookalike(carol.Address, 4242);
            vm.SendAddress = fake;
            Settle();
            AddressText known = Find<AddressText>(window, "Lookalike.Known");
            AddressText candidate = Find<AddressText>(window, "Lookalike.Candidate");
            var differ = Enumerable.Range(0, fake.Length).Where(i => fake[i] != carol.Address[i]).ToHashSet();
            bool middle = differ.Count > 0 && differ.All(i => i >= MoneroAddressEnds && i < fake.Length - MoneroAddressEnds);
            bool addresses = known.Address == carol.Address && candidate.Address == fake;
            bool marksBoth = MarkedIndices(candidate, IsUnderlined).SetEquals(differ) && MarkedIndices(known, IsUnderlined).SetEquals(differ);
            bool whole = candidate.Inlines!.Text == fake && known.Inlines!.Text == carol.Address;
            bool label = window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "Mira's address" && t.IsEffectivelyVisible);

            SaveShot(window, outDir, "send-lookalike-compare");
            candidate.SelectAll();
            candidate.Copy();
            Run(Task.Delay(100));
            Task<string?> copied = clipboard.TryGetTextAsync();
            Run(copied);
            bool copyIntact = copied.Result == fake;

            // A screen reader or a test reads the block as the plain address.
            string announced = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(candidate).GetName();
            bool named = announced == fake;

            Expect(middle && addresses && marksBoth && whole && label && copyIntact && named,
                "Lookalike comparison ok: the warning sets the address beside that of the contact, marks the differing characters in both, and the text stays the plain address when copied and announced.",
                $"Lookalike comparison: differ in the middle only={middle}, addresses={addresses}, marks both={marksBoth}, whole text={whole}, label={label}, copy intact={copyIntact} ('{copied.Result?.Length}'), announced={named}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Checks that recipients added to a payment get the same treatment as the first. The owning contact is named, the
    /// first and last six characters are set apart, and one resembling a known address gets its own comparison, which closes
    /// and returns when the address changes (the warning of the form still names the recipient).</summary>
    private static void CheckExtraRecipientsShowNamesAndWarnings(string outDir)
    {
        WalletViewModel vm = Wallet();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            vm.SendAddress = SampleAddress('5', 11);
            vm.AddRecipientCommand.Execute(null);
            Settle();
            RecipientRow row = vm.ExtraRecipients[0];
            ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");

            ContactBadge? Named() => window.GetVisualDescendants().OfType<ContactBadge>()
                .FirstOrDefault(t => Avalonia.Automation.AutomationProperties.GetAutomationId(t) == "Send.ExtraRecipientName");
            Border? Callout() => window.GetVisualDescendants().OfType<Border>()
                .FirstOrDefault(b => Avalonia.Automation.AutomationProperties.GetAutomationId(b) == "Send.ExtraLookalike");

            bool quietFirst = Named() is not { IsEffectivelyVisible: true } && Callout() is not { IsEffectivelyVisible: true };

            row.Address = carol.Address;
            Settle();
            bool named = Named() is { IsEffectivelyVisible: true, ContactName: "Mira" } && Callout() is not { IsEffectivelyVisible: true };
            AddressText ends = Find<AddressText>(window, "Send.ExtraRecipientEnds");
            bool endsShown = ends.IsEffectivelyVisible && ends.Inlines!.Text == carol.Address[..6] + Ellipsis + carol.Address[^6..];

            string fake = Lookalike(carol.Address, 77);
            row.Address = fake;
            Settle();
            Border? callout = Callout();
            bool warned = callout is { IsEffectivelyVisible: true } && Named() is not { IsEffectivelyVisible: true }
                          && callout.GetVisualDescendants().OfType<AddressText>().Any(t => t.Address == carol.Address)
                          && callout.GetVisualDescendants().OfType<AddressText>().Any(t => t.Address == fake);
            bool formStillNames = vm.SendAddressLookalike.StartsWith("Recipient 2: ", StringComparison.Ordinal);
            SaveShot(window, outDir, "wallet-send-recipient-lookalike");

            // Closed, it returns when what it shows changes.
            Button? close = callout is null ? null : CloseButtons.CloseButtonOf(callout);
            close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            bool closed = Callout() is not { IsEffectivelyVisible: true };
            row.Address = Lookalike(carol.Address, 78);
            Settle();
            bool back = Callout() is { IsEffectivelyVisible: true };

            row.Address = string.Empty;
            Settle();
            bool gone = Callout() is not { IsEffectivelyVisible: true } && Named() is not { IsEffectivelyVisible: true };

            Expect(quietFirst && named && endsShown && warned && formStillNames && close is not null && closed && back && gone,
                "Extra recipients ok: a row names its contact, sets its ends apart and shows its own lookalike comparison, which closes and returns when the address changes.",
                $"Extra recipients: quiet first={quietFirst}, named={named}, ends={endsShown}, warned={warned}, form names recipient 2={formStillNames}, " +
                $"close button={close is not null}, closed={closed}, back={back}, gone={gone}");
        }
        finally
        {
            window.Close();
        }
    }

    private static IEnumerable<int> EndsOf(string address) => Enumerable.Range(0, 6).Concat(Enumerable.Range(address.Length - 6, 6));

    /// <summary>Checks that the send review sets the first and last six characters of every recipient apart (bold, in ion) in
    /// both themes, while the address remains one text: copied it is the address, and a screen reader or the end-to-end test
    /// reads the plain address.</summary>
    private static void CheckConfirmSetsTheRecipientEndsApart(string outDir)
    {
        var wrong = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            foreach (bool several in new[] { false, true })
            {
                WalletViewModel vm = (WalletViewModel)(several ? WalletSendConfirmMulti() : WalletSendConfirm());
                Window window = ShowWallet(vm);
                try
                {
                    AddressText[] shown = several
                        ? window.GetVisualDescendants().OfType<AddressText>().Where(t => t.IsEffectivelyVisible && vm.ConfirmLines.Any(l => l.Address == t.Address)).ToArray()
                        : [Find<AddressText>(window, "SendConfirm.Recipient")];
                    string[] expected = several ? vm.ConfirmLines.Select(l => l.Address).ToArray() : [vm.ConfirmSendAddress];
                    if (shown.Length != expected.Length || !shown.Select(t => t.Address).SequenceEqual(expected))
                    {
                        wrong.Add($"{theme}: {shown.Length} addresses shown, {expected.Length} expected");
                        continue;
                    }

                    Color ion = ThemeColor(shown[0], "IonBrush");
                    foreach (AddressText text in shown)
                    {
                        string address = text.Address!;
                        bool marked = MarkedIndices(text, r => r.FontWeight == FontWeight.Bold).SetEquals(EndsOf(address));
                        bool inks = text.Inlines!.OfType<Run>().Where(r => r.FontWeight == FontWeight.Bold).All(r => ColorOf(r.Foreground) == ion);
                        bool whole = text.Inlines!.Text == address;
                        // read in full, in groups of four, after what it is ("Recipient address: " or "Recipient 2 address: ")
                        string spoken = Avalonia.Automation.Peers.ControlAutomationPeer.CreatePeerForElement(text).GetName();
                        bool announced = spoken.StartsWith("Recipient", StringComparison.Ordinal) && spoken.EndsWith(": " + Xrypt.Engine.Money.ReviewText.InGroupsOfFour(address), StringComparison.Ordinal)
                                         && spoken.Replace(" ", string.Empty).EndsWith(address, StringComparison.Ordinal);
                        if (!marked || !inks || !whole || !announced)
                        {
                            wrong.Add($"{theme}{(several ? " (several)" : string.Empty)}: marked={marked}, inks={inks}, whole={whole}, announced={announced}");
                        }
                    }

                    if (theme == AppTheme.Dark)
                    {
                        SaveShot(window, outDir, several ? "wallet-send-confirm-multi-ends" : "wallet-send-confirm-ends");
                    }
                }
                finally
                {
                    window.Close();
                }
            }
        }

        AppTheme.Apply(AppTheme.Dark);

        // A copy of the selected recipient yields the address.
        WalletViewModel copyVm = (WalletViewModel)WalletSendConfirm();
        Window copyWindow = ShowWallet(copyVm);
        bool copied = false;
        try
        {
            if (copyWindow.Clipboard is { } clipboard)
            {
                AddressText text = Find<AddressText>(copyWindow, "SendConfirm.Recipient");
                text.SelectAll();
                text.Copy();
                Run(Task.Delay(100));
                Task<string?> got = clipboard.TryGetTextAsync();
                Run(got);
                copied = got.Result == copyVm.ConfirmSendAddress;
            }
        }
        finally
        {
            copyWindow.Close();
        }

        Expect(wrong.Count == 0 && copied,
            "Review ends ok: the first and last six characters of each recipient are bold in ion in both themes, and the address stays plain text when announced and copied.",
            $"Review ends: copy intact={copied}; {string.Join("; ", wrong)}");
    }

    /// <summary>Returns where the decimal point is, or would be, as drawn: the left edge of the point, or of the space before
    /// the unit when the amount has none.</summary>
    private static double DecimalPointX(TextBlock amount, Visual root)
    {
        string text = amount.Text ?? string.Empty;
        int at = text.IndexOf('.');
        if (at < 0)
        {
            at = text.IndexOf(' ');
        }

        return BoxIn(amount, root).Left + amount.TextLayout.HitTestTextPosition(at).X;
    }

    /// <summary>Checks that the amount, the network fee and the total in the review line up on their decimal points, whatever
    /// their lengths, and not merely on their right ends.</summary>
    private static void CheckConfirmAlignsDecimalPoints(string outDir)
    {
        var wrong = new List<string>();
        (string Amount, string Fee, string Total)[] cases =
        [
            ("0.25 XMR", "0.00003066 XMR", "0.25003066 XMR"),
            ("12 XMR", "0.00003066 XMR", "12.00003066 XMR"),
            ("3.5 XMR", "0.0000442 XMR", "3.5000442 XMR"),
        ];
        foreach ((string amount, string fee, string total) in cases)
        {
            WalletViewModel vm = (WalletViewModel)WalletSendConfirm();
            vm.ConfirmAmountText = amount;
            vm.SendFeeText = fee;
            vm.SendTotalText = total;
            Window window = ShowWallet(vm);
            try
            {
                double[] x = new[] { "SendConfirm.Amount", "SendConfirm.Fee", "SendConfirm.Total" }
                    .Select(id => DecimalPointX(Find<TextBlock>(window, id), window)).ToArray();
                if (x.Max() - x.Min() > 1.01) // layout rounding places each text block on a whole pixel
                {
                    wrong.Add($"'{amount}' '{fee}' '{total}': points at {x[0]:0.0}, {x[1]:0.0}, {x[2]:0.0}");
                }

                if (amount == "0.25 XMR")
                {
                    SaveShot(window, outDir, "wallet-send-confirm-aligned");
                }
            }
            finally
            {
                window.Close();
            }
        }

        Expect(wrong.Count == 0,
            "Review amounts ok: the amount, fee and total line up on their decimal points.",
            "Review amounts: " + string.Join("; ", wrong));
    }

    /// <summary>Checks that a lookalike recipient in the review is shown beside the address it resembles, each recipient under
    /// its own heading when there are several, with the differing characters marked.</summary>
    private static void CheckConfirmShowsLookalikeBesideTheRealAddress(string outDir)
    {
        WalletViewModel vm = (WalletViewModel)WalletSendConfirmMulti();
        ContactRow carol = vm.Profile.Contacts.First(c => c.Name == "Mira");
        string fake = Lookalike(carol.Address, 4343);
        vm.ConfirmLines[1] = new ConfirmLine("Unknown", fake, "0.05 XMR");
        vm.ConfirmLookalike = vm.LookalikeWarningFor(vm.ConfirmLines.Select(l => l.Address).ToList());
        Window window = ShowWallet(vm);
        try
        {
            AddressText known = Find<AddressText>(window, "Lookalike.Known");
            AddressText candidate = Find<AddressText>(window, "Lookalike.Candidate");
            var differ = Enumerable.Range(0, fake.Length).Where(i => fake[i] != carol.Address[i]).ToHashSet();
            bool pair = known.Address == carol.Address && candidate.Address == fake;
            bool marks = MarkedIndices(candidate, IsUnderlined).SetEquals(differ) && MarkedIndices(known, IsUnderlined).SetEquals(differ);
            bool heading = window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "Recipient 2" && t.IsEffectivelyVisible);
            bool warned = Find<TextBlock>(window, "SendConfirm.Lookalike").Text!.StartsWith("Recipient 2: ", StringComparison.Ordinal);
            SaveShot(window, outDir, "wallet-send-confirm-lookalike");
            Expect(pair && marks && heading && warned,
                "Review lookalike ok: a recipient resembling a known address is shown beside it under its heading, with the differing characters marked.",
                $"Review lookalike: pair={pair}, marks={marks}, heading={heading}, still named={warned}");
        }
        finally
        {
            window.Close();
        }
    }
}
