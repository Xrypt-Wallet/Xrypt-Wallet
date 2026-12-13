using Avalonia.Controls;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Money;

namespace Xrypt.ScreenChecks;

/// <summary>Builds the screens of the browser link and of Enhanced Security.</summary>
internal static partial class Program
{
    private static MainWindowViewModel Shell(Window w) => (MainWindowViewModel)w.DataContext!;

    private static string RequestLink(char prefix) =>
        MoneroUri.Build(new MoneroPaymentRequest(SampleAddress(prefix, 21), 1.5m, "Order 4471", "Shop Example"));

    /// <summary>Builds Settings after Chrome is connected. In the throwaway profile the registry lives in memory on
    /// Windows and a temporary home is used elsewhere.</summary>
    private static ViewModelBase SettingsBrowserLink()
    {
        var vm = new SettingsViewModel { Section = SettingsSection.Companion };
        vm.ConnectBrowserCommand.Execute("chrome");
        return vm;
    }

    private static ViewModelBase UnlockWithRequest() => new UnlockViewModel
    {
        PendingRequestNote = "A payment request from your browser is waiting. Unlock to review it in the Send tab.",
    };

    /// <param name="settled">Shows the state a moment later, with Review no longer held, as a screenshot would.</param>
    private static WalletViewModel WalletBrowserRequest(char prefix, bool settled = true)
    {
        WalletViewModel vm = Wallet();
        if (vm.ApplyPaymentRequest(new OutsidePayment(RequestLink(prefix), CompanionCaller.Chrome, "https://shop.example")) is not PaymentOffer.Shown and var refused)
        {
            Failures.Add("The browser request was refused: " + refused);
        }

        vm.ReviewHeld = !settled && vm.ReviewHeld;
        return vm;
    }

    private static ViewModelBase WalletConfirmRequest()
    {
        WalletViewModel vm = WalletBrowserRequest('5');
        vm.ConfirmSendAddress = SampleAddress('5', 21);
        vm.ConfirmFromText = "From Daily";
        vm.ConfirmRequestSource = "Arrived from outside Xrypt: your browser (shop.example). Xrypt cannot confirm the sender, so check the address.";
        vm.ApplyCapturedRequest(vm.CaptureRequest([vm.SendAddress.Trim()])); // the request's own words, as Review captures them
        vm.SendSummary = "Default priority · built and signed, not broadcast yet";
        vm.ConfirmAmountText = "1.5 XMR";
        vm.SendFeeText = "0.00003066 XMR";
        vm.SendTotalText = "1.50003066 XMR";
        vm.ShowSendConfirm = true;
        vm.ConfirmHeld = false; // the state a moment after it opens
        return vm;
    }

    /// <summary>Shows the green border that Enhanced Security draws around the window.</summary>
    private static void ShowEnhancedBorder(Window w)
    {
        SelectTab(w, 0);
        Shell(w).EnhancedSecurityActive = true;
    }

    private static void ShowIntegrityNotice(Window w)
    {
        SelectTab(w, 0);
        Shell(w).ShowNotice("Your Chrome connection to Xrypt was changed and does not point to Xrypt anymore. " +
                            "If that was not you, a different program may be trying to pose as Xrypt. Review it in Settings.",
            warning: true, offersSettings: true);
    }

    /// <summary>Shows a browser request that arrived while the user was filling the Send form; it waits behind Open it.</summary>
    private static void ShowHeldRequest(Window w)
    {
        SelectTab(w, 1);
        Shell(w).HeldRequestNote = "A payment request from your browser (shop.example) is waiting, because the Send form holds a payment you started. " +
                                   "Open it to place it in the Send form instead.";
    }

    /// <summary>Shows a browser asking for a new receive address; the app names the site and waits for Share address.</summary>
    private static void ShowReceiveAsk(Window w)
    {
        SelectTab(w, 0);
        Shell(w).ReceiveAskNote = "Chrome requests a new receive address for shop.example. " +
                                  "Click Share address, then ask again in Chrome within 2 minutes. Its label will be only “Browser”.";
    }

    private static void ShowEnhancedConfirm(Window w)
    {
        Shell(w).EnhancedSecurityActive = true; // stays on during the wait for Leave it on
        Shell(w).ConfirmingEnhancedSecurity = true;
        Shell(w).EnhancedSecurityCountdown = $"Enhanced Security is on. Press Leave it on within {MainWindowViewModel.EnhancedSecurityConfirmSeconds} s to confirm that Xrypt still receives your clicks, or it switches itself off.";
        ScrollToNamed(w, "Settings.EnhancedCard", above: 40);
    }

    /// <summary>Checks that a browser request lands in the Send tab with its source, and that one for another network is
    /// flagged at once.</summary>
    private static void CheckBrowserRequestLandsInSend()
    {
        WalletViewModel vm = WalletBrowserRequest('5');
        Expect(vm.SelectedTab == 1, "a browser request opens the Send tab");
        Expect(vm.SendAddress == SampleAddress('5', 21), "the request's address is in the form");
        Expect(vm.SendAmountText == "1.5", "the request's amount is in the form, not " + vm.SendAmountText);
        Expect(vm.PaymentRequestNote.StartsWith("Opened from your browser (shop.example).", StringComparison.Ordinal)
               && vm.PaymentRequestNote.Contains("“Shop Example: Order 4471”", StringComparison.Ordinal) && !vm.PaymentRequestIsProblem,
            "the note says where from first, then what, quoted: " + vm.PaymentRequestNote);

        WalletViewModel wrong = WalletBrowserRequest('4');
        Expect(wrong.PaymentRequestIsProblem && wrong.PaymentRequestNote.Contains("Stagenet", StringComparison.Ordinal),
            "a mainnet request in a stagenet wallet is flagged at once: " + wrong.PaymentRequestNote);

        // A link pasted by hand afterwards does not count as coming from the browser.
        vm.SendAddress = MoneroUri.Build(new MoneroPaymentRequest(SampleAddress('5', 22), 2m));
        Expect(!vm.PaymentRequestNote.Contains("browser", StringComparison.Ordinal), "a pasted link keeps no browser source: " + vm.PaymentRequestNote);

        // Review waits a moment after a request lands, so a click meant for something else cannot land on it.
        WalletViewModel held = WalletBrowserRequest('5', settled: false);
        Expect(held.ReviewHeld && !held.CanReview, "Review is held right after a request fills the form");

        // A request never replaces an open confirmation, the user's own form or a payment to check, and never enters a watch-only wallet.
        var other = new OutsidePayment(RequestLink('5'), CompanionCaller.Firefox, string.Empty);
        WalletViewModel confirming = Wallet();
        confirming.ShowSendConfirm = true;
        Expect(confirming.ApplyPaymentRequest(other) == PaymentOffer.Confirming, "a request never replaces a payment being confirmed");

        WalletViewModel typed = Wallet();
        typed.SendAddress = SampleAddress('5', 30);
        Expect(typed.ApplyPaymentRequest(other) == PaymentOffer.FormInUse && typed.SendAddress == SampleAddress('5', 30),
            "a request never replaces an address the user typed");

        WalletViewModel edited = WalletBrowserRequest('5');
        edited.SendAmountText = "2";
        Expect(edited.ApplyPaymentRequest(other) == PaymentOffer.FormInUse && edited.SendAmountText == "2",
            "a request never replaces a request whose amount the user changed");

        WalletViewModel untouched = WalletBrowserRequest('5');
        Expect(untouched.ApplyPaymentRequest(other) == PaymentOffer.Shown && untouched.PaymentRequestNote.Contains("took the place of an earlier request", StringComparison.Ordinal),
            "an untouched request is replaced, and the note says so: " + untouched.PaymentRequestNote);

        WalletViewModel check = Wallet();
        check.SendResult = "The payment may have been sent.";
        check.SendOutcome = SendOutcome.NeedsCheck;
        Expect(check.ApplyPaymentRequest(other) == PaymentOffer.CheckLastPayment && check.SendNeedsCheck,
            "a request never hides a payment that may have gone out");

        // A note cannot fake a line or turn the warning around.
        string sneaky = "monero:" + SampleAddress('5', 21) + "?tx_description=Rent%0AOpened%20from%20your%20bank%E2%80%AE";
        WalletViewModel spoof = Wallet();
        spoof.ApplyPaymentRequest(new OutsidePayment(sneaky, CompanionCaller.Chrome, "http://shop.example"));
        Expect(spoof.PaymentRequestNote.Split('\n').Length == 2 && spoof.PaymentRequestNote.Contains("“Rent Opened from your bank”", StringComparison.Ordinal)
               && spoof.PaymentRequestNote.Contains("(http://shop.example, not encrypted)", StringComparison.Ordinal),
            "a request's note is cleaned and a plain http page is marked: " + spoof.PaymentRequestNote);
        Console.WriteLine("Browser link ok: a browser request fills Send with its source and holds Review; a wrong network is flagged; " +
                          "a confirmation, the user's own form or a payment to check is never replaced.");
    }

    private static void Expect(bool ok, string what)
    {
        if (!ok)
        {
            Failures.Add("Browser link: " + what);
        }
    }
}
