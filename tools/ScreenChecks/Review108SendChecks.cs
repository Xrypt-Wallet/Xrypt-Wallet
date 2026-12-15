using Avalonia;
using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.Controls;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the 1.0.8 send items. U1: a saved contact is a badge only an exact address match can show, and what a
/// request says about itself is a muted quote block under who says it, never in that style, with a request that names a
/// saved contact for another address called out, in the form and in the review, in every theme. U3: the review is read by a
/// screen reader in full and in order (every value named, the focus on the heading, Send now named by amount and address),
/// Esc and Cancel close it, the progress of a send is announced, and a payment is made from the keyboard.</summary>
internal static partial class Program
{
    private const string MiraMention = "This request mentions Mira, but the address is not the one saved for Mira.";

    private static void CheckReview108(string outDir)
    {
        CheckIntegratedReview(outDir);
        CheckSavedContactBadgeAndRequestWords(outDir);
        CheckRequestNamingAContactIsCalledOut();
        CheckReviewKeepsContactAndRequestApart(outDir);
        CheckReviewValuesAreNamed(outDir);
        CheckReviewFocusAndReadingOrder();
        CheckReviewEscAndCancel();
        CheckSendProgressIsAnnounced();
        CheckKeyboardOnlyStagenetSend(outDir);
    }

    private static void CheckIntegratedReview(string outDir)
    {
        const string integrated = "5E4xMUpChatBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVPkQhNkvcj1x1zLZFQa";
        string standard = SampleAddress('5', 7493);
        foreach (int height in new[] { 560, 760 })
        {
            WalletViewModel vm = Wallet();
            ReviewOf(vm, [standard]);
            Window window = ShowTall(vm, height);
            try
            {
                window.Width = 900;
                Settle();
                var recipient = FindIn<AddressText>(window, "SendConfirm.Recipient");
                bool complete = recipient is { IsEffectivelyVisible: true, Shorten: false } && recipient.Address == standard
                                && recipient.TextWrapping == Avalonia.Media.TextWrapping.Wrap;
                vm.CancelSendCommand.Execute(null);
                ReviewOf(vm, [standard, integrated]);
                Settle();
                bool held = vm.IntegratedWarningPending && !vm.CanSendReviewedPayment
                            && FindIn<Button>(window, "SendConfirm.AcceptIntegrated") is { IsEffectivelyVisible: true };
                Run(vm.ConfirmSendCommand.ExecuteAsync(null));
                bool refused = vm.ShowSendConfirm;
                vm.AcknowledgeIntegratedCommand.Execute(null);
                bool acknowledged = !vm.IntegratedWarningPending && vm.ConfirmHeld;
                vm.CancelSendCommand.Execute(null);
                ReviewOf(vm, [integrated]);
                Settle();
                if (height == 760)
                {
                    window.Width = 1080;
                    window.Height = 900;
                    Settle();
                    SaveFrame(window, outDir, "send-integrated");
                }

                bool reset = vm.IntegratedWarningPending && !vm.CanSendReviewedPayment
                             && FindIn<AddressText>(window, "SendConfirm.Recipient")?.Address == integrated;
                Expect(complete && held && refused && acknowledged && reset,
                    $"Payment review at {height}: full address and separate integrated-address confirmation.",
                    $"Payment review at {height}: full={complete}, held={held}, refused={refused}, acknowledged={acknowledged}, reset={reset}");
                vm.CancelSendCommand.Execute(null);
            }
            finally
            {
                window.Close();
            }
        }
    }

    private static Window ShowTall(WalletViewModel vm, double height = 1300)
    {
        var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = height };
        window.Show();
        Settle();
        return window;
    }

    /// <summary>Builds a wallet whose form holds a payment request from a page, as the Browser link fills it.</summary>
    private static WalletViewModel WalletWithRequest(string address, string description, string recipient = "Shop Example")
    {
        WalletViewModel vm = Wallet();
        string link = MoneroUri.Build(new MoneroPaymentRequest(address, 1m, description, recipient));
        PaymentOffer offer = vm.ApplyPaymentRequest(new OutsidePayment(link, CompanionCaller.Chrome, "https://shop.example"));
        if (offer != PaymentOffer.Shown)
        {
            Failures.Add("The request was refused: " + offer);
        }

        vm.ReviewHeld = false; // the hold of Review does not tick in a check
        return vm;
    }

    /// <summary>Puts the review of a payment to <paramref name="addresses"/> on screen as the review of a prepared payment
    /// shows it: the texts the review captures (the saved contact, what the request said, the notices) set as Review sets
    /// them, then the prepared payment itself.</summary>
    private static void ReviewOf(WalletViewModel vm, string[] addresses, TransferResult? tx = null)
    {
        (string From, string Says, string Words, string Mention) request = vm.CaptureRequest(addresses);
        bool several = addresses.Length > 1;
        vm.ConfirmFromText = "From Daily";
        vm.ConfirmRequestSource = request.From.Length > 0
            ? $"Arrived from outside Xrypt: {request.From}. Xrypt cannot confirm the sender, so check the address."
            : string.Empty;
        vm.ApplyCapturedRequest(request);
        vm.ConfirmHasSeveral = several;
        vm.ConfirmSendAddress = several ? string.Empty : addresses[0];
        vm.ConfirmRecipientName = several ? string.Empty : vm.Profile.ContactNameFor(addresses[0]) ?? string.Empty;
        vm.ConfirmLookalike = vm.LookalikeWarningFor(addresses.ToList());
        vm.SendSummary = "Default priority · built and signed, not broadcast yet";
        vm.ConfirmAmountText = several ? "0.45 XMR" : "0.25 XMR";
        vm.SendFeeText = "0.00003066 XMR";
        vm.SendTotalText = several ? "0.45003066 XMR" : "0.25003066 XMR";
        vm.PreparedForCheck(
            tx ?? new TransferResult { TxHash = SampleTxId(4401), TxKey = SampleTxId(4402), Amount = 250_000_000_000, Fee = 30_660_000, TxMetadata = "00" },
            addresses.Select(a => new SentDestination { Address = a, Amount = several ? 225_000_000_000UL : 250_000_000_000UL }).ToList());
        if (several)
        {
            for (int i = 0; i < vm.ConfirmLines.Count; i++)
            {
                ConfirmLine line = vm.ConfirmLines[i];
                vm.ConfirmLines[i] = line with { Number = i + 1 };
            }
        }
    }

    private static void Measured(List<string> failed, Window window, string theme, string what, TextBlock? text, double need = 4.5)
    {
        if (text is null)
        {
            failed.Add($"{theme} {what}: not found");
            return;
        }

        (double p5, _) = MeasuredContrast(window, text);
        if (p5 < need)
        {
            failed.Add($"{theme} {what}: {p5:0.00}:1, needs {need}:1");
        }
    }

    private static TextBlock? TextBlockOf(Window window, string id) => FindIn<TextBlock>(window, id);

    /// <summary>U1 in the form: an address that is exactly a saved contact's shows the "Saved contact" badge and no quote; a
    /// request's words, even ones that read like a contact or like the badge, show only in the muted quote block under who
    /// says them (never in the accent of the badge), said to be unchecked, and a request that names a saved contact but pays
    /// another address is called out with an icon and words. In every theme, with the contrast of each text measured.</summary>
    private static void CheckSavedContactBadgeAndRequestWords(string outDir)
    {
        var failed = new List<string>();
        string other = SampleAddress('5', 4401);
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);

                // A. The address of a saved contact: the badge, and nothing a request could have said.
                WalletViewModel vm = Wallet();
                ContactRow mira = vm.Profile.Contacts.First(c => c.Name == "Mira");
                vm.SendAddress = mira.Address;
                Window window = ShowTall(vm);
                try
                {
                    SelectTab(window, 1);
                    Settle();
                    ContactBadge? badge = FindIn<ContactBadge>(window, "Send.RecipientName");
                    TextBlock? words = badge?.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault();
                    bool shown = badge is { IsEffectivelyVisible: true, ContactName: "Mira" };
                    string spoken = badge is null ? string.Empty : ControlAutomationPeer.CreatePeerForElement(badge.GetVisualDescendants().OfType<NamedTextBlock>().First()).GetName();
                    if (!shown || spoken != "Saved contact: Mira")
                    {
                        failed.Add($"{theme}: badge shown={shown}, read as '{spoken}'");
                    }

                    if (words is not null && ColorOf(words.Foreground) != ThemeColor(words, "AccentBrush"))
                    {
                        failed.Add($"{theme}: the badge is not in the accent style");
                    }

                    if (OnScreen(window, "Send.RequestQuote") || OnScreen(window, "Send.LookalikeCallout"))
                    {
                        failed.Add($"{theme}: a contact match shows a quote or a warning");
                    }

                    Measured(failed, window, theme, "badge", words);
                    SaveShot(window, outDir, "send-contact-badge" + suffix);
                }
                finally
                {
                    window.Close();
                }

                // B. A request with a contact's name in its words and another address: the quote block and the warning, no badge.
                vm = WalletWithRequest(other, "Pay Mira, invoice 12");
                window = ShowTall(vm);
                try
                {
                    SelectTab(window, 1);
                    Settle();
                    var quote = FindIn<Border>(window, "Send.RequestQuote");
                    string says = TextBlockOf(window, "Send.RequestSays")?.Text ?? string.Empty;
                    string said = TextBlockOf(window, "Send.RequestWords")?.Text ?? string.Empty;
                    bool tail = quote?.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "Not checked by Xrypt") == true;
                    if (quote is not { IsEffectivelyVisible: true } || says != "shop.example says:" || !said.Contains("Pay Mira, invoice 12", StringComparison.Ordinal) || !tail)
                    {
                        failed.Add($"{theme}: quote shown={quote?.IsEffectivelyVisible}, says '{says}', words '{said}', unchecked caption={tail}");
                    }

                    if (OnScreen(window, "Send.RecipientName"))
                    {
                        failed.Add($"{theme}: a request's words earned the Saved contact badge");
                    }

                    // Nothing in the quote block takes the accent of the badge or a status color.
                    Avalonia.Media.Color accent = quote is null ? default : ThemeColor(quote, "AccentBrush");
                    if (quote is not null && quote.GetVisualDescendants().OfType<TextBlock>().Any(t => ColorOf(t.Foreground) == accent))
                    {
                        failed.Add($"{theme}: the request's words are drawn in the accent style");
                    }

                    if (quote is not null && quote.GetVisualAncestors().Any(a => a is ContactBadge))
                    {
                        failed.Add($"{theme}: the quote sits inside a badge");
                    }

                    var callout = FindIn<Border>(window, "Send.LookalikeCallout");
                    string mention = TextBlockOf(window, "Send.RequestMention")?.Text ?? string.Empty;
                    bool icon = callout?.GetVisualDescendants().OfType<Icon>().Any(i => i.IsEffectivelyVisible) == true;
                    bool danger = callout?.Classes.Contains("danger") == true;
                    if (callout is not { IsEffectivelyVisible: true } || mention != MiraMention || !icon || !danger || callout is null || CloseButtons.CloseButtonOf(callout) is null)
                    {
                        failed.Add($"{theme}: warning shown={callout?.IsEffectivelyVisible}, says '{mention}', icon={icon}, danger={danger}, closable={callout is not null && CloseButtons.CloseButtonOf(callout) is not null}");
                    }

                    if (FindIn<Border>(window, "Send.PaymentRequest") is null && FindIn<TextBlock>(window, "Send.PaymentRequest") is { } lead
                        && CloseButtons.CloseButtonOf(lead.GetVisualAncestors().OfType<Border>().First(b => b.Classes.Contains("callout"))) is null)
                    {
                        failed.Add($"{theme}: the request notice cannot be closed");
                    }

                    Measured(failed, window, theme, "request words", TextBlockOf(window, "Send.RequestWords"));
                    Measured(failed, window, theme, "request source", TextBlockOf(window, "Send.RequestSays"));
                    Measured(failed, window, theme, "unchecked caption", quote?.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text == "Not checked by Xrypt"));
                    Measured(failed, window, theme, "contact warning", TextBlockOf(window, "Send.RequestMention"));
                    SaveShot(window, outDir, "send-request-mentions-contact" + suffix);
                }
                finally
                {
                    window.Close();
                }

                // C. Words that imitate the badge, on a stranger's address, and a request for the contact's own address.
                vm = WalletWithRequest(other, "Saved contact: Mira (address checked)", recipient: string.Empty);
                window = ShowTall(vm);
                try
                {
                    SelectTab(window, 1);
                    Settle();
                    if (OnScreen(window, "Send.RecipientName") || !OnScreen(window, "Send.RequestQuote"))
                    {
                        failed.Add($"{theme}: words imitating the badge: badge={OnScreen(window, "Send.RecipientName")}, quote={OnScreen(window, "Send.RequestQuote")}");
                    }
                }
                finally
                {
                    window.Close();
                }

                vm = WalletWithRequest(mira.Address, "Pay Mira, invoice 12");
                window = ShowTall(vm);
                try
                {
                    SelectTab(window, 1);
                    Settle();
                    if (!OnScreen(window, "Send.RecipientName") || !OnScreen(window, "Send.RequestQuote") || OnScreen(window, "Send.RequestMention"))
                    {
                        failed.Add($"{theme}: a request for the contact's own address: badge={OnScreen(window, "Send.RecipientName")}, quote={OnScreen(window, "Send.RequestQuote")}, warning={OnScreen(window, "Send.RequestMention")}");
                    }

                    if (suffix.Length == 0)
                    {
                        SaveShot(window, outDir, "send-request-for-contact");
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
            "Contact badge ok: an exact address match shows the Saved contact badge, a request's words show only in the muted quote block under who says them, never in the badge style, and a request naming a contact it does not pay is called out, in every theme.",
            "Contact badge: " + string.Join("; ", failed));
    }

    /// <summary>The words of a request name a saved contact: the warning names it unless the address is that contact's, only whole
    /// words count, case and accents are ignored, several names are all said, it follows the address being edited, and it joins
    /// the lookalike warning in one callout.</summary>
    private static void CheckRequestNamingAContactIsCalledOut()
    {
        var failed = new List<string>();
        string other = SampleAddress('5', 4402);

        WalletViewModel vm = WalletWithRequest(other, "Pay Mira, invoice 12");
        ContactRow mira = vm.Profile.Contacts.First(c => c.Name == "Mira");
        ContactRow juno = vm.Profile.Contacts.First(c => c.Name == "Juno's Prints");
        if (vm.PrimaryAddressMention != MiraMention || !vm.PrimaryAddressWarned)
        {
            failed.Add($"exact sentence: '{vm.PrimaryAddressMention}'");
        }

        vm.SendAddress = mira.Address; // the request's address was changed to the contact's: no request is left to call out
        if (vm.PrimaryAddressMention.Length != 0 || vm.PaymentRequestWords.Length != 0)
        {
            failed.Add($"edited to the contact's address: '{vm.PrimaryAddressMention}' / '{vm.PaymentRequestWords}'");
        }

        vm = WalletWithRequest(mira.Address, "Pay Mira, invoice 12");
        if (vm.PrimaryAddressMention.Length != 0)
        {
            failed.Add("the contact's own address was called out: " + vm.PrimaryAddressMention);
        }

        foreach ((string words, string expected, string why) in new[]
                 {
                     ("Order 4471 from the shop", string.Empty, "no name"),
                     ("Miranda's invoice", string.Empty, "part of a longer word"),
                     ("PAY MIRA", MiraMention, "case"),
                     ("Pay Míra", MiraMention, "accent"),
                     ("Mira and Juno's Prints", "This request mentions Juno's Prints and Mira, but the address is not the one saved for Juno's Prints or Mira.", "two names"),
                 })
        {
            vm = WalletWithRequest(other, words, recipient: string.Empty);
            if (vm.PrimaryAddressMention != expected)
            {
                failed.Add($"{why}: '{vm.PrimaryAddressMention}'");
            }
        }

        // The words of an earlier request are gone with its note, and with them the call-out.
        vm = WalletWithRequest(other, "Pay Mira, invoice 12");
        vm.SendAddress = SampleAddress('5', 4403);
        if (vm.PrimaryAddressMention.Length != 0 || vm.PaymentRequestNote.Length != 0 || vm.PaymentRequestWords.Length != 0 || vm.PaymentRequestSays.Length != 0)
        {
            failed.Add("a changed address kept the request's words");
        }

        // It shares the callout with a lookalike warning, each with its own icon and words.
        vm = WalletWithRequest(Lookalike(mira.Address, 4404), "Pay Mira");
        Window window = ShowTall(vm);
        try
        {
            SelectTab(window, 1);
            Settle();
            var callout = FindIn<Border>(window, "Send.LookalikeCallout");
            int icons = callout?.GetVisualDescendants().OfType<Icon>().Count(i => i.IsEffectivelyVisible && i.Data is not null && i.Width < 20) ?? 0;
            if (callout is not { IsEffectivelyVisible: true } || !OnScreen(window, "Send.RequestMention") || !OnScreen(window, "Send.Lookalike") || icons < 3) // two warnings and the close button
            {
                failed.Add($"mention and lookalike in one callout: callout={callout?.IsEffectivelyVisible}, mention={OnScreen(window, "Send.RequestMention")}, lookalike={OnScreen(window, "Send.Lookalike")}, icons={icons}");
            }

            // Closed, it stays closed until what it says changes.
            Button? close = callout is null ? null : CloseButtons.CloseButtonOf(callout);
            close?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            bool closed = !OnScreen(window, "Send.LookalikeCallout");
            if (close is null || !closed)
            {
                failed.Add($"closing it: button={close is not null}, closed={closed}");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Contact mention ok: a request that names a saved contact for another address is called out by name, whole words only, case and accents ignored, and not for the contact's own address.",
            "Contact mention: " + string.Join("; ", failed));
    }

    /// <summary>U1 in the review: a payment to a saved contact shows the badge and no quote; a payment that answers a request
    /// shows the quote block under who says it (never a badge for its words) and the call-out; with several recipients a
    /// saved contact has its badge on its line. In every theme, with the contrast of each text measured.</summary>
    private static void CheckReviewKeepsContactAndRequestApart(string outDir)
    {
        var failed = new List<string>();
        string other = SampleAddress('5', 4411);
        try
        {
            foreach (string theme in AllThemes)
            {
                AppTheme.Apply(theme);
                string suffix = SuffixOf(theme);

                WalletViewModel vm = Wallet();
                ContactRow mira = vm.Profile.Contacts.First(c => c.Name == "Mira");
                ReviewOf(vm, [mira.Address]);
                Window window = ShowTall(vm);
                try
                {
                    var badge = FindIn<ContactBadge>(window, "SendConfirm.RecipientName");
                    if (badge is not { IsEffectivelyVisible: true, ContactName: "Mira" } || OnScreen(window, "SendConfirm.RequestQuote") || OnScreen(window, "SendConfirm.WarningCallout"))
                    {
                        failed.Add($"{theme}: contact: badge={badge?.IsEffectivelyVisible}, quote={OnScreen(window, "SendConfirm.RequestQuote")}, warning={OnScreen(window, "SendConfirm.WarningCallout")}");
                    }

                    Measured(failed, window, theme, "review badge", badge?.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault());
                    SaveShot(window, outDir, "wallet-send-confirm-contact" + suffix);
                }
                finally
                {
                    window.Close();
                }

                vm = WalletWithRequest(other, "Pay Mira, invoice 12");
                ReviewOf(vm, [other]);
                window = ShowTall(vm);
                try
                {
                    var quote = FindIn<Border>(window, "SendConfirm.RequestQuote");
                    string says = TextBlockOf(window, "SendConfirm.RequestSays")?.Text ?? string.Empty;
                    string said = TextBlockOf(window, "SendConfirm.RequestWords")?.Text ?? string.Empty;
                    bool tail = quote?.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == "Not checked by Xrypt") == true;
                    if (quote is not { IsEffectivelyVisible: true } || says != "shop.example says:" || !said.Contains("Pay Mira, invoice 12", StringComparison.Ordinal) || !tail)
                    {
                        failed.Add($"{theme}: request: quote={quote?.IsEffectivelyVisible}, says '{says}', words '{said}', caption={tail}");
                    }

                    if (OnScreen(window, "SendConfirm.RecipientName"))
                    {
                        failed.Add($"{theme}: a request's words earned the badge in the review");
                    }

                    Avalonia.Media.Color accent = quote is null ? default : ThemeColor(quote, "AccentBrush");
                    if (quote is not null && quote.GetVisualDescendants().OfType<TextBlock>().Any(t => ColorOf(t.Foreground) == accent))
                    {
                        failed.Add($"{theme}: the request's words are in the accent style in the review");
                    }

                    var warning = FindIn<Border>(window, "SendConfirm.WarningCallout");
                    string mention = TextBlockOf(window, "SendConfirm.RequestMention")?.Text ?? string.Empty;
                    bool icon = warning?.GetVisualDescendants().OfType<Icon>().Any(i => i.IsEffectivelyVisible) == true;
                    if (warning is not { IsEffectivelyVisible: true } || mention != MiraMention || !icon || CloseButtons.CloseButtonOf(warning) is null)
                    {
                        failed.Add($"{theme}: call-out shown={warning?.IsEffectivelyVisible}, says '{mention}', icon={icon}");
                    }

                    Measured(failed, window, theme, "review request words", TextBlockOf(window, "SendConfirm.RequestWords"));
                    Measured(failed, window, theme, "review request source", TextBlockOf(window, "SendConfirm.RequestSays"));
                    Measured(failed, window, theme, "review unchecked caption", quote?.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text == "Not checked by Xrypt"));
                    Measured(failed, window, theme, "review contact warning", TextBlockOf(window, "SendConfirm.RequestMention"));
                    SaveShot(window, outDir, "wallet-send-confirm-request-mention" + suffix);
                }
                finally
                {
                    window.Close();
                }

                // Several recipients: the saved contact has its badge on its line, a stranger has none.
                vm = Wallet();
                ReviewOf(vm, [mira.Address, other]);
                window = ShowTall(vm);
                try
                {
                    ContactBadge[] badges = window.GetVisualDescendants().OfType<ContactBadge>().Where(b => b.IsEffectivelyVisible).ToArray();
                    if (badges.Length != 1 || badges[0].ContactName != "Mira")
                    {
                        failed.Add($"{theme}: several recipients show {badges.Length} badges");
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
            "Review contact ok: the review shows a saved contact as the badge, a request's words in the quote block under who says them with the call-out for a contact it names, and each recipient of several its own badge, in every theme.",
            "Review contact: " + string.Join("; ", failed));
    }

    /// <summary>Walks the content of the accessibility tree below <paramref name="root"/> in order: the name, the control and the
    /// top of every named element that shows.</summary>
    private static List<(string Name, Control Owner, double Top)> ReadingOrder(Window window, Control root)
    {
        var found = new List<(string, Control, double)>();
        void Walk(AutomationPeer peer)
        {
            if (peer is ControlAutomationPeer { Owner: Control owner } && owner.IsEffectivelyVisible && peer.IsContentElement())
            {
                string name = peer.GetName().Trim();
                if (name.Length > 0)
                {
                    found.Add((name, owner, BoxIn(owner, window).Top));
                }
            }

            foreach (AutomationPeer child in peer.GetChildren())
            {
                Walk(child);
            }
        }

        Walk(ControlAutomationPeer.CreatePeerForElement(root));
        return found;
    }

    /// <summary>U3, the names: every value of the review says what it is (Amount, Network fee, Total, Recipient address in full in
    /// groups of four, Saved contact, Request from, and the words of the request under who says them), the heading and Send now are
    /// named (Send now by the amount and the first and last six characters), every control has a name, and no warning relies on
    /// color alone: each carries an icon and words.</summary>
    private static void CheckReviewValuesAreNamed(string outDir)
    {
        var failed = new List<string>();
        string other = SampleAddress('5', 4421);
        string NameOf(Window w, string id) => ControlAutomationPeer.CreatePeerForElement(FindIn<Control>(w, id) ?? throw new InvalidOperationException("no " + id)).GetName();

        // One payment with everything: a request from a page, a lookalike of a saved contact, a high fee.
        WalletViewModel vm = Wallet();
        ContactRow mira = vm.Profile.Contacts.First(c => c.Name == "Mira");
        string lookalike = Lookalike(mira.Address, 4422);
        vm = WalletWithRequest(lookalike, "Pay Mira, invoice 12");
        vm.SendFeeWarning = "This fee is unusually high (4.0% of the amount). Unless you picked a high priority deliberately, cancel and check your node.";
        ReviewOf(vm, [lookalike]);
        Window window = ShowTall(vm, 1500);
        try
        {
            string groups = ReviewText.InGroupsOfFour(lookalike);
            (string first, string last) = ReviewText.Ends(lookalike);
            (string Id, string Want)[] expected =
            [
                ("SendConfirm.Heading", "Review payment"),
                ("SendConfirm.BigTotal", "Total to pay: 0.25003066 XMR"),
                ("SendConfirm.Amount", "Amount: 0.25 XMR"),
                ("SendConfirm.Fee", "Network fee: 0.00003066 XMR"),
                ("SendConfirm.Total", "Total: 0.25003066 XMR"),
                ("SendConfirm.Recipient", "Recipient address: " + groups),
                ("SendConfirm.RequestSource", "Request from your browser (shop.example). Xrypt cannot confirm the sender, so check the address."),
                ("SendConfirm.Send", $"Send now. 0.25 XMR to the address starting {first} and ending {last}."),
                ("SendConfirm.Cancel", "Cancel"),
            ];
            foreach ((string id, string want) in expected)
            {
                string name = NameOf(window, id);
                if (name != want)
                {
                    failed.Add($"{id} is read as '{name}', not '{want}'");
                }
            }

            if (!ReviewText.InGroupsOfFour(lookalike).Split(' ').All(g => g.Length is >= 1 and <= 4) || groups.Replace(" ", string.Empty) != lookalike)
            {
                failed.Add("the address is not read in groups of four");
            }

            string send = NameOf(window, "SendConfirm.Send");
            if (!send.Contains("0.25 XMR", StringComparison.Ordinal) || !send.Contains(first, StringComparison.Ordinal) || !send.Contains(last, StringComparison.Ordinal))
            {
                failed.Add("Send now does not say the amount and the ends of the address: " + send);
            }

            // The labels the values carry in their names are not read again on their own.
            foreach (string label in new[] { "Amount", "Network fee", "Total" })
            {
                TextBlock? shown = window.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault(t => t.Text == label && t.IsEffectivelyVisible);
                if (shown is not null && ControlAutomationPeer.CreatePeerForElement(shown).IsContentElement())
                {
                    failed.Add($"the label '{label}' is read as well as the value named after it");
                }
            }

            // The quote block says who, then the words, then that nobody checked them.
            string quote = string.Join(" | ", ReadingOrder(window, FindIn<Control>(window, "SendConfirm.RequestQuote")!).Select(r => r.Name));
            if (!quote.StartsWith("shop.example says:", StringComparison.Ordinal) || !quote.Contains("Pay Mira, invoice 12", StringComparison.Ordinal) || !quote.EndsWith("Not checked by Xrypt", StringComparison.Ordinal))
            {
                failed.Add("the quote is read as: " + quote);
            }

            // Every control named; every warning with an icon and words.
            int before = Failures.Count;
            CheckAccessibleNames("review-108", window);
            if (Failures.Count > before)
            {
                failed.Add("a control of the review has no name: " + Failures[^1]);
            }

            Control sheet = FindIn<Control>(window, "SendConfirm")!;
            Border[] warnings = sheet.GetVisualDescendants().OfType<Border>()
                .Where(b => b.IsEffectivelyVisible && b.Classes.Contains("callout") && (b.Classes.Contains("warning") || b.Classes.Contains("danger"))).ToArray();
            if (warnings.Length < 3)
            {
                failed.Add($"expected at least the irreversible, lookalike and fee warnings, found {warnings.Length}");
            }

            foreach (Border w in warnings)
            {
                bool icon = w.GetVisualDescendants().OfType<Icon>().Any(i => i.IsEffectivelyVisible && i.Data is not null);
                bool words = w.GetVisualDescendants().OfType<TextBlock>().Any(t => t.IsEffectivelyVisible && (t.Text ?? string.Empty).Length > 10);
                if (!icon || !words || CloseButtons.CloseButtonOf(w) is null)
                {
                    failed.Add($"a {string.Join(' ', w.Classes.Where(c => c is "warning" or "danger"))} notice has icon={icon}, words={words}, closable={CloseButtons.CloseButtonOf(w) is not null}");
                }
            }

            SaveShot(window, outDir, "wallet-send-confirm-named");
        }
        finally
        {
            window.Close();
        }

        // Several recipients: each line is read as its own recipient, with the address in groups of four.
        vm = Wallet();
        mira = vm.Profile.Contacts.First(c => c.Name == "Mira");
        ReviewOf(vm, [mira.Address, other]);
        window = ShowTall(vm);
        try
        {
            string[] names = ReadingOrder(window, FindIn<Control>(window, "SendConfirm.Recipients")!).Select(r => r.Name).ToArray();
            bool lines = names.Contains("Recipient 1 address: " + ReviewText.InGroupsOfFour(mira.Address), StringComparer.Ordinal)
                         && names.Contains("Recipient 2 address: " + ReviewText.InGroupsOfFour(other), StringComparer.Ordinal)
                         && names.Contains("Recipient 1 amount: 0.225 XMR", StringComparer.Ordinal) && names.Contains("Recipient 2 amount: 0.225 XMR", StringComparer.Ordinal)
                         && names.Contains("Saved contact: Mira", StringComparer.Ordinal);
            string send = NameOf(window, "SendConfirm.Send");
            if (!lines || send != "Send now. 0.45 XMR to 2 recipients.")
            {
                failed.Add($"several recipients: read as [{string.Join(" | ", names)}], Send now '{send}'");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Review names ok: every value of the review is named for what it is (the address in groups of four), Send now says the amount and the ends of the address, and every warning has an icon and words.",
            "Review names: " + string.Join("; ", failed));
    }

    /// <summary>U3, focus and order: the review takes the focus on its heading (never on Send now), Tab then goes through the
    /// sheet in reading order from top to bottom and cycles inside it, the accessibility tree lists the values in the same
    /// order, and the focus goes back to where it was when the review closes.</summary>
    private static void CheckReviewFocusAndReadingOrder()
    {
        var failed = new List<string>();
        string other = SampleAddress('5', 4431);
        WalletViewModel vm = WalletWithRequest(other, "Pay Mira, invoice 12");
        vm.SendFeeWarning = "This fee is unusually high (4.0% of the amount). Unless you picked a high priority deliberately, cancel and check your node.";
        Window window = ShowTall(vm, 1500);
        try
        {
            SelectTab(window, 1);
            Settle();
            Button review = Find<Button>(window, "Send.Review");
            review.Focus(NavigationMethod.Tab);
            Settle();
            ReviewOf(vm, [other]); // opens the review
            Settle();

            Control heading = Find<Control>(window, "SendConfirm.Heading");
            if (!heading.IsFocused)
            {
                failed.Add($"the focus is on {(Focused(window) as Control)?.GetType().Name ?? "nothing"}, not the heading");
            }

            Control sheet = window.GetVisualDescendants().OfType<Border>().First(b => b.Name == "ConfirmSheet");
            Button send = Find<Button>(window, "SendConfirm.Send");
            var stops = new List<(string Id, double Top)>();
            string firstStop = string.Empty;
            for (int i = 0; i < 16; i++)
            {
                Press(window, PhysicalKey.Tab);
                if (Focused(window) is not Control now || !Within(now, sheet) || ReferenceEquals(now, send) || send.IsFocused)
                {
                    failed.Add($"Tab {i + 1} reached {(Focused(window) as Control)?.GetType().Name ?? "nothing"} outside the sheet or Send now");
                    break;
                }

                string id = AutomationProperties.GetAutomationId(now) is { Length: > 0 } given ? given : now.GetType().Name;
                if (i == 0)
                {
                    firstStop = id;
                }
                else if (id == firstStop && stops.Count > 1)
                {
                    break; // the cycle came round
                }

                stops.Add((id, BoxIn(now, window).Top));
            }

            if (stops.Count < 4)
            {
                failed.Add($"only {stops.Count} stops in the sheet: {string.Join(", ", stops.Select(s => s.Id))}");
            }

            for (int i = 1; i < stops.Count; i++)
            {
                if (stops[i].Top < stops[i - 1].Top - 1)
                {
                    failed.Add($"Tab went up from {stops[i - 1].Id} to {stops[i].Id}");
                }
            }

            if (stops.Count > 0 && stops[^1].Id != "SendConfirm.Cancel")
            {
                failed.Add($"the last stop is {stops[^1].Id}, not Cancel");
            }

            // The tree lists the same things in the same order.
            // A close button is read after the notice it closes, though it sits at the top right of it, so it is left out of the
            // top-to-bottom test.
            List<(string Name, Control Owner, double Top)> tree = ReadingOrder(window, sheet);
            List<(string Name, Control Owner, double Top)> flow = tree.Where(t => t.Name != "Close this message").ToList();
            for (int i = 1; i < flow.Count; i++)
            {
                if (flow[i].Top < flow[i - 1].Top - 1)
                {
                    failed.Add($"the tree goes up from '{flow[i - 1].Name}' to '{flow[i].Name}'");
                    break;
                }
            }

            string[] names = tree.Select(t => t.Name).ToArray();
            string[] order =
            [
                "Review payment", "Total to pay: ", "From Daily", "RECIPIENT", "Recipient address: ", "Amount: ", "Network fee: ", "Total: ",
                "Request from ", "shop.example says:", "This request mentions Mira", "This fee is unusually high", "Cancel", "Send now.",
            ];
            int at = -1;
            foreach (string name in order)
            {
                int index = Array.FindIndex(names, at + 1, n => n.StartsWith(name, StringComparison.Ordinal));
                if (index < 0)
                {
                    failed.Add($"'{name}' is missing from the reading order, or comes before the one above it: [{string.Join(" | ", names.Select(n => n.Length > 30 ? n[..30] : n))}]");
                    break;
                }

                at = index;
            }

            Press(window, PhysicalKey.Escape);
            if (vm.ShowSendConfirm)
            {
                failed.Add("Esc did not close the review");
            }

            if (!review.IsFocused)
            {
                failed.Add($"the focus went to {(Focused(window) as Control)?.GetType().Name ?? "nothing"}, not back to Review & send");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Review order ok: the review takes the focus on its heading, Tab goes through it in reading order and cycles inside it without reaching Send now, the tree lists the values in that order, and the focus returns to Review & send.",
            "Review order: " + string.Join("; ", failed));
    }

    /// <summary>U3, closing: Esc and Cancel answer Cancel (nothing is sent, the prepared payment is dropped), a key press on
    /// the heading or on Cancel never sends, and closing one of the notices does not close the review.</summary>
    private static void CheckReviewEscAndCancel()
    {
        var failed = new List<string>();
        string payee = SampleAddress('5', 4441);
        WalletViewModel vm = Wallet();
        Window window = ShowTall(vm, 1100);
        try
        {
            SelectTab(window, 1);
            Settle();

            bool Closed() => !vm.ShowSendConfirm && vm.ConfirmSendAddress.Length == 0 && vm.SendOutcome == SendOutcome.None && !vm.Sending;

            ReviewOf(vm, [payee]);
            Settle();
            Press(window, PhysicalKey.Enter); // on the heading: nothing happens
            if (!vm.ShowSendConfirm || vm.Sending || vm.SendOutcome != SendOutcome.None)
            {
                failed.Add("Enter on the heading did something");
            }

            Press(window, PhysicalKey.Escape);
            if (!Closed())
            {
                failed.Add("Esc did not cancel");
            }

            ReviewOf(vm, [payee]);
            Settle();
            Find<Button>(window, "SendConfirm.Irreversible.Dismiss").RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Settle();
            if (!vm.ShowSendConfirm)
            {
                failed.Add("closing a notice closed the review");
            }

            Button cancel = Find<Button>(window, "SendConfirm.Cancel");
            ((IInvokeProvider)ControlAutomationPeer.CreatePeerForElement(cancel)).Invoke(); // the click
            Settle();
            if (!Closed())
            {
                failed.Add("the Cancel button did not cancel");
            }

            ReviewOf(vm, [payee]);
            Settle();
            cancel.Focus(NavigationMethod.Tab);
            Press(window, PhysicalKey.Enter); // a key press on Cancel is Cancel, never a send
            if (!Closed())
            {
                failed.Add("Enter on Cancel did not cancel");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Review close ok: Esc and Cancel answer Cancel and drop the prepared payment, and no key press on the heading or Cancel sends.",
            "Review close: " + string.Join("; ", failed));
    }

    /// <summary>U3, announcements: preparing and sending are told politely (a live region that draws nothing), and how a send
    /// ended is told by the outcome, politely when sent and at once when it did not or may not have gone out.</summary>
    private static void CheckSendProgressIsAnnounced()
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        Window window = ShowTall(vm, 900);
        try
        {
            SelectTab(window, 1);
            Settle();
            TextBlock note = Find<TextBlock>(window, "Send.Announcement");
            AutomationPeer peer = ControlAutomationPeer.CreatePeerForElement(note);
            string Said() => peer.GetName();

            if (peer.GetLiveSetting() != AutomationLiveSetting.Polite || note.Opacity != 0 || note.IsHitTestVisible)
            {
                failed.Add($"the announcement is {peer.GetLiveSetting()}, opacity {note.Opacity}");
            }

            if (Said().Length != 0)
            {
                failed.Add("it says something while nothing is happening: " + Said());
            }

            vm.Sending = true;
            Settle();
            string preparing = Said();
            vm.RelayingForCheck(true);
            Settle();
            string sending = Said();
            vm.RelayingForCheck(false);
            vm.Sending = false;
            Settle();
            if (preparing != "Preparing the payment for review." || sending != "Sending the payment." || Said().Length != 0)
            {
                failed.Add($"preparing '{preparing}', sending '{sending}', after '{Said()}'");
            }

            (SendOutcome outcome, string text, AutomationLiveSetting live)[] ends =
            [
                (SendOutcome.Sent, "0.25 XMR sent", AutomationLiveSetting.Polite),
                (SendOutcome.Failed, "The transaction could not be prepared.", AutomationLiveSetting.Assertive),
                (SendOutcome.NeedsCheck, "Broadcasting failed. Look in History before you send again.", AutomationLiveSetting.Assertive),
            ];
            foreach ((SendOutcome outcome, string text, AutomationLiveSetting live) in ends)
            {
                vm.SendResult = text;
                vm.SendOutcome = outcome;
                Settle();
                TextBlock result = Find<TextBlock>(window, "Send.Result");
                AutomationPeer resultPeer = ControlAutomationPeer.CreatePeerForElement(result);
                if (resultPeer.GetLiveSetting() != live || resultPeer.GetName() != text || !result.IsEffectivelyVisible)
                {
                    failed.Add($"{outcome}: live={resultPeer.GetLiveSetting()}, says '{resultPeer.GetName()}'");
                }
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Send announcements ok: preparing and sending are announced politely by a live region that draws nothing, a sent payment politely, and a payment not sent or to be checked at once.",
            "Send announcements: " + string.Join("; ", failed));
    }

    /// <summary>U3, a payment from the keyboard: Ctrl+2 opens Send, Tab and typing fill the form, Enter on Review &amp; send runs
    /// it; the review takes the focus on its heading; no key press (Enter on the heading, Esc, Enter on Cancel) sends; and Send
    /// now answers only an activation (as a screen reader gives it), not while it is held and after the hold. In process there
    /// is no wallet-rpc, so the review is placed as a prepared payment (as the other checks do) and the broadcast fails and asks
    /// for a check; the real stagenet payment is made by the end-to-end test of the CI.</summary>
    private static void CheckKeyboardOnlyStagenetSend(string outDir)
    {
        var failed = new List<string>();
        var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
        WalletViewModel vm = Fill(WalletViewModel.ForPreview(secrets));
        string payee = SampleAddress('5', 4451);
        string txid = SampleTxId(4452);
        Window window = ShowTall(vm, 1100);
        try
        {
            window.KeyPressQwerty(PhysicalKey.Digit2, RawInputModifiers.Control);
            window.KeyReleaseQwerty(PhysicalKey.Digit2, RawInputModifiers.Control);
            Settle();
            if (vm.SelectedTab != 1)
            {
                failed.Add("Ctrl+2 did not open Send");
            }

            bool TabTo(string id, int most)
            {
                for (int i = 0; i < most; i++)
                {
                    Press(window, PhysicalKey.Tab);
                    if (Focused(window) is Control c && AutomationProperties.GetAutomationId(c) == id)
                    {
                        return true;
                    }
                }

                return false;
            }

            if (!TabTo("Send.Address", 40))
            {
                failed.Add("Tab never reached the address");
            }

            window.KeyTextInput(payee);
            Settle();
            if (!TabTo("Send.Amount", 4))
            {
                failed.Add("Tab did not go on to the amount");
            }

            window.KeyTextInput("0.25");
            Settle();
            if (vm.SendAddress != payee || vm.SendAmountText != "0.25")
            {
                failed.Add($"typing: address ok={vm.SendAddress == payee}, amount '{vm.SendAmountText}'");
            }

            if (!TabTo("Send.Review", 12))
            {
                failed.Add("Tab never reached Review & send");
            }

            Press(window, PhysicalKey.Enter);
            bool ran = WaitFor(() => !vm.Sending && vm.SendResult.Length > 0, 60);
            if (!ran || vm.ShowSendConfirm)
            {
                failed.Add($"Enter on Review & send: ran={ran}, result '{vm.SendResult}' (with no wallet-rpc it cannot build the payment)");
            }

            // The review of a prepared payment, as Review opens it.
            vm.SendResult = string.Empty;
            ReviewOf(vm, [payee], new TransferResult { TxHash = txid, TxKey = SampleTxId(4453), Amount = 250_000_000_000, Fee = 30_660_000, TxMetadata = "00" });
            Settle();
            if (!Find<Control>(window, "SendConfirm.Heading").IsFocused)
            {
                failed.Add("the review did not take the focus on its heading");
            }

            SaveShot(window, outDir, "wallet-send-confirm-keyboard");
            Press(window, PhysicalKey.Enter); // on the heading
            Press(window, PhysicalKey.Space);
            if (!vm.ShowSendConfirm || vm.SendOutcome != SendOutcome.None || vm.Relaying || vm.Sending)
            {
                failed.Add("a key press on the heading sent or closed the review");
            }

            // Send now is activated as a screen reader does, through its automation peer. Held, it does nothing.
            Button send = Find<Button>(window, "SendConfirm.Send");
            var invoke = (IInvokeProvider)ControlAutomationPeer.CreatePeerForElement(send);
            vm.ConfirmHeld = true;
            Settle();
            try
            {
                invoke.Invoke();
            }
            catch (Exception)
            {
                // a disabled button refuses; either way nothing may be sent
            }

            Settle();
            if (!vm.ShowSendConfirm || vm.SendOutcome != SendOutcome.None || vm.Relaying)
            {
                failed.Add("Send now answered while it was held");
            }

            vm.ConfirmHeld = false;
            Settle();
            invoke.Invoke();
            bool done = WaitFor(() => !vm.Sending && !vm.Relaying && vm.SendOutcome != SendOutcome.None, 60);
            Settle();
            bool recorded = secrets.Payments.TryGetValue(txid, out SentPayment? kept) && kept.NeedsCheck;
            if (!done || vm.ShowSendConfirm || vm.SendOutcome != SendOutcome.NeedsCheck || !recorded)
            {
                failed.Add($"activating Send now: done={done}, review closed={!vm.ShowSendConfirm}, outcome {vm.SendOutcome}, recorded={recorded} ('{vm.SendResult}')");
            }

            AutomationLiveSetting live = AutomationProperties.GetLiveSetting(Find<TextBlock>(window, "Send.Result"));
            if (live != AutomationLiveSetting.Assertive || !OnScreen(window, "Send.Result"))
            {
                failed.Add($"the outcome is not announced at once ({live})");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0,
            "Keyboard send ok: Ctrl+2, Tab, typing and Enter fill and review a payment, the review takes the focus on its heading, no key press sends, and Send now answers an activation only after its hold.",
            "Keyboard send: " + string.Join("; ", failed));
    }
}
