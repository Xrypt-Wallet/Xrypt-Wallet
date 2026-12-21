using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.App;
using Xrypt.Engine.Browser;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks Choose coins on the Send tab, the review naming where the coins it spends came in (with the notice
/// for coins received at addresses with different labels), and a new restore height from the wallet info.</summary>
internal static partial class Program
{
    private static void CheckCoinChoice(string outDir)
    {
        RunCheck(nameof(CheckChooseCoins), () => CheckChooseCoins(outDir));
        RunCheck(nameof(CheckChosenCoinsAreTheFormsOwn), CheckChosenCoinsAreTheFormsOwn);
        RunCheck(nameof(CheckCoinSourceNames), CheckCoinSourceNames);
        RunCheck(nameof(CheckReviewNamesTheCoins), () => CheckReviewNamesTheCoins(outDir));
        RunCheck(nameof(CheckRestoreHeightChange), () => CheckRestoreHeightChange(outDir));
        RunCheck(nameof(CheckSuggestedRestoreHeight), () => CheckSuggestedRestoreHeight(outDir));
        RunCheck(nameof(CheckChosenCoinsHeldDuringPayment), CheckChosenCoinsHeldDuringPayment);
    }

    /// <summary>Checks the chosen coins during a payment. While a payment is built from the ticked coins or reviewed, the
    /// ticks are fixed, because the review names what was built. Refresh in the header does not scan during a build or
    /// while the refresh gate is held, since a coin found then could be spent. A sweep from chosen coins says how many it
    /// takes, and a review whose coins cannot be read says so in the same words for a real and a decoy wallet.</summary>
    private static void CheckChosenCoinsHeldDuringPayment()
    {
        var failed = new List<string>();
        WalletViewModel vm = WalletCoins();
        Window window = ShowWallet(vm);
        try
        {
            SelectTab(window, 1);
            Settle();
            vm.ToggleChooseCoinsCommand.Execute(null);
            Settle();
            CheckBox box = CoinBoxes(window).Single(b => b.IsEnabled);
            bool editable = vm.CoinChoicesEditable && box.IsEffectivelyEnabled;
            vm.Sending = true;
            Settle();
            bool heldBuilding = !vm.CoinChoicesEditable && !box.IsEffectivelyEnabled;
            vm.Sending = false;
            vm.ShowSendConfirm = true;
            Settle();
            bool heldReview = !vm.CoinChoicesEditable && !box.IsEffectivelyEnabled;
            vm.ShowSendConfirm = false;
            Settle();
            bool editableAgain = vm.CoinChoicesEditable && box.IsEffectivelyEnabled;
            if (!editable || !heldBuilding || !heldReview || !editableAgain)
            {
                failed.Add($"ticks: editable={editable}, held while building={heldBuilding}, held under the review={heldReview}, editable after={editableAgain}");
            }
        }
        finally
        {
            window.Close();
        }

        // Refresh in the header scans neither during a build nor while the gate is held, and scans once it is free.
        WalletViewModel refresh = WalletCoins();
        int scans = 0;
        refresh.RefreshScanForCheck = _ =>
        {
            scans++;
            return Task.CompletedTask;
        };
        refresh.Sending = true;
        Run(refresh.RefreshCommand.ExecuteAsync(null));
        bool noScanBuilding = scans == 0;
        refresh.Sending = false;
        refresh.RefreshGateForCheck.Wait();
        Run(refresh.RefreshCommand.ExecuteAsync(null));
        bool noScanGateHeld = scans == 0 && refresh.RefreshDueForCheck;
        refresh.RefreshGateForCheck.Release();
        Run(refresh.RefreshCommand.ExecuteAsync(null));
        bool scannedWhenFree = scans == 1 && refresh.RefreshGateForCheck.CurrentCount == 1;
        if (!noScanBuilding || !noScanGateHeld || !scannedWhenFree)
        {
            failed.Add($"Refresh: no scan while building={noScanBuilding}, none with the gate held={noScanGateHeld}, one when free={scannedWhenFree} ({scans})");
        }

        // A build from chosen coins waits for a refresh in flight even with nothing frozen, and without chosen coins it does not wait.
        WalletViewModel plain = Wallet();
        plain.RefreshGateForCheck.Wait();
        Task<(string? Wait, int Built)> free = plain.BuildWithFrozenCoinsAsync(() => Task.FromResult(1), CancellationToken.None);
        Task<(string? Wait, int Built)> chosen = plain.BuildWithFrozenCoinsAsync(() => Task.FromResult(2), CancellationToken.None, chosenCoins: true);
        Settle();
        bool waited = free.IsCompletedSuccessfully && !chosen.IsCompleted;
        plain.RefreshGateForCheck.Release();
        try { Run(chosen); } catch (Exception) { /* nothing to pause without a backend; getting past the gate is what counts */ }
        bool wentOn = chosen.IsCompleted;
        if (!waited || !wentOn)
        {
            failed.Add($"build from chosen coins: waits on the refresh gate={waited}, goes on once it is free={wentOn}");
        }

        // A sweep of chosen coins says what it takes, and never more than wallet-rpc named.
        bool sweepWords = WalletViewModel.SweptOfChosen(3, 3) == "the 3 coins you picked" && WalletViewModel.SweptOfChosen(1, 1) == "the coin you picked"
                          && WalletViewModel.SweptOfChosen(2, 3) == "2 of the 3 coins you picked" && WalletViewModel.SweptOfChosen(0, 3) == "at most 3 coins you picked";
        if (!sweepWords)
        {
            failed.Add($"sweep words: '{WalletViewModel.SweptOfChosen(2, 3)}', '{WalletViewModel.SweptOfChosen(0, 3)}'");
        }

        // With no backend the coins cannot be read, and the review says so for a real and a decoy wallet alike.
        WalletProfile decoyProfile = SampleProfile();
        WalletViewModel decoy = Fill(ProfileViewModel.ForPreview(decoyProfile).Start());
        string spent = SampleKeyImage(42);
        var notes = new List<string>();
        foreach (WalletViewModel w in new[] { WalletCoins(), decoy })
        {
            Run(w.ShowSpentCoinsAsync(0, [spent], chosen: true));
            notes.Add(w.HasConfirmCoins + "|" + w.ConfirmCoinSources.Count + "|" + w.ConfirmCoinsNote + "|" + w.ConfirmCoinsLinkNotice);
        }

        bool unread = notes[0] == "True|0|Xrypt could not work out which of your coins this payment spends. Uses only the coins you picked.|" && notes[0] == notes[1];
        if (!unread)
        {
            failed.Add("coins unread: " + string.Join(" vs ", notes));
        }

        Expect(failed.Count == 0,
            "Chosen coins during a payment ok: the ticks are held while it is built and reviewed, Refresh in the header skips a scan during a build or with the gate held, a sweep says how many chosen coins it takes, and unreadable coins are reported alike for a real and a decoy wallet.",
            "Chosen coins during a payment: " + string.Join("; ", failed));
    }

    private static List<CheckBox> CoinBoxes(Window window) =>
        window.GetVisualDescendants().OfType<CheckBox>().Where(b => AutomationProperties.GetAutomationId(b) == "Send.CoinChoiceBox").ToList();

    /// <summary>Checks the Choose coins list. It shows the coins of the account with tick boxes, and only a coin that
    /// can be spent now can be ticked (frozen and maturing coins are listed, named and grayed). The summary follows the
    /// ticks and is masked with Hide amounts; a total the ticked coins cannot cover is refused before a build; Review and
    /// Send max with the list open and nothing ticked say so; a ticked coin frozen since is unticked; and closing the list
    /// or changing account forgets the ticks. A watch-only wallet does not offer the list.</summary>
    private static void CheckChooseCoins(string outDir)
    {
        var failed = new List<string>();
        string spendable = SampleKeyImage(42);
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            string suffix = theme == AppTheme.Dark ? string.Empty : "-light";
            WalletViewModel vm = WalletCoins();
            vm.SendAddress = SampleAddress('5', 11);
            vm.SendAmountText = "1";
            Window window = ShowWallet(vm);
            try
            {
                SelectTab(window, 1);
                Settle();
                bool offered = OnScreen(window, "Send.ChooseCoins") && !OnScreen(window, "Send.CoinChoice");
                vm.ToggleChooseCoinsCommand.Execute(null);
                Settle();
                List<CheckBox> boxes = CoinBoxes(window);
                bool listed = OnScreen(window, "Send.CoinChoice") && vm.CoinChoices.Count == 4 && boxes.Count == 4 && vm.ChooseCoinsLabel == "Let the wallet pick";
                bool onlySpendable = vm.CoinChoices.Where(c => c.CanChoose).Select(c => c.KeyImage).SequenceEqual([spendable])
                                     && boxes.Count(b => b.IsEnabled) == 1;
                bool named = boxes.All(b => AutomationProperties.GetName(b) is { Length: > 0 })
                             && vm.CoinChoices.Single(c => c.IsFrozen).AccessibleName.EndsWith(", frozen", StringComparison.Ordinal)
                             && vm.CoinChoices.Count(c => c.AccessibleName.EndsWith(", maturing", StringComparison.Ordinal)) == 2;
                boxes.Single(b => b.IsEnabled).IsChecked = true; // the same as a click or Space
                vm.CoinChoices.Single(c => c.IsFrozen).IsChosen = true; // a frozen coin stays unticked, whatever sets it
                Settle();
                bool ticked = vm.ChosenCoinsForCheck.SequenceEqual([spendable]) && vm.ChosenCoinsSummary == "1 coin · 3.371017420331 XMR"
                              && !vm.CoinChoices.Single(c => c.IsFrozen).IsChosen && boxes.Count(b => b.IsChecked == true) == 1;
                ScrollToNamed(window, "Send.CoinChoice", above: 150);
                Settle();
                SaveShot(window, outDir, "wallet-send-choose-coins" + suffix);
                if (suffix.Length == 0)
                {
                    CheckAccessibleNames("wallet-send-choose-coins", window);
                }

                if (!offered || !listed || !onlySpendable || !named || !ticked)
                {
                    failed.Add($"{theme}: offered={offered}, listed={listed}, only the spendable one={onlySpendable}, named={named}, ticked={ticked} ('{vm.ChosenCoinsSummary}')");
                }

                if (suffix.Length > 0)
                {
                    continue;
                }

                vm.SendAmountText = "5";
                Run(vm.ReviewSendCommand.ExecuteAsync(null));
                bool shortRefused = vm.SendResult.StartsWith("The coins you picked hold less than that (3.371017420331 XMR)", StringComparison.Ordinal) && !vm.ShowSendConfirm;
                vm.Profile.SetHideBalances(true);
                Settle();
                Run(vm.ReviewSendCommand.ExecuteAsync(null));
                bool hidden = !vm.ChosenCoinsSummary.Contains("XMR", StringComparison.Ordinal) && !vm.SendResult.Contains("XMR", StringComparison.Ordinal)
                              && vm.ChosenCoinsForCheck.Count == 1 && vm.CoinChoices.All(c => !c.AmountText.Contains("XMR", StringComparison.Ordinal));
                vm.Profile.SetHideBalances(false);
                Settle();

                vm.CoinChoices.Single(c => c.CanChoose).IsChosen = false;
                vm.SendAmountText = "1";
                Run(vm.ReviewSendCommand.ExecuteAsync(null));
                bool noneTicked = vm.SendResult.StartsWith("Select one or more coins", StringComparison.Ordinal) && vm.ChosenCoinsSummary == "Nothing selected yet";
                vm.SendResult = string.Empty;
                Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
                bool noneTickedMax = vm.SendResult.StartsWith("Select one or more coins", StringComparison.Ordinal);

                // A ticked coin frozen since (on the Coins tab or in another window) is unticked when the list follows.
                vm.CoinChoices.Single(c => c.CanChoose).IsChosen = true;
                vm.FreezeForPreview(spendable);
                vm.SetCoins(SampleCoins(SampleKeyImage(41)));
                Settle();
                bool frozenSince = vm.ChosenCoinsForCheck.Count == 0 && vm.CoinChoices.All(c => !c.CanChoose);

                // Closing the list forgets the ticks.
                WalletViewModel other = WalletCoins();
                other.ToggleChooseCoinsCommand.Execute(null);
                other.CoinChoices.Single(c => c.CanChoose).IsChosen = true;
                other.ToggleChooseCoinsCommand.Execute(null);
                bool closedForgets = !other.ChoosingCoins && other.ChosenCoinsForCheck.Count == 0 && other.CoinChoices.Count == 0;
                other.ToggleChooseCoinsCommand.Execute(null);
                bool reopenedEmpty = other.ChosenCoinsForCheck.Count == 0 && other.CoinChoices.All(c => !c.IsChosen);

                // Another account shows its own coins with nothing ticked.
                other.CoinChoices.Single(c => c.CanChoose).IsChosen = true;
                var business = new AccountChoice(1, "Studio");
                other.Accounts.Add(business);
                other.SelectedAccount = business;
                Settle();
                bool accountForgets = other.ChosenCoinsForCheck.Count == 0 && other.CoinChoices.Count == 0;

                if (!shortRefused || !hidden || !noneTicked || !noneTickedMax || !frozenSince || !closedForgets || !reopenedEmpty || !accountForgets)
                {
                    failed.Add($"short refused={shortRefused} ('{vm.SendResult}'), hidden amounts={hidden}, none ticked={noneTicked}, none ticked for Send max={noneTickedMax}, " +
                               $"frozen since unticked={frozenSince}, closing forgets={closedForgets}, reopened empty={reopenedEmpty}, another account forgets={accountForgets}");
                }
            }
            finally
            {
                window.Close();
                AppTheme.Apply(AppTheme.Dark);
            }
        }

        WalletViewModel watch = (WalletViewModel)WalletWatchOnly();
        Window watchWindow = ShowWallet(watch);
        try
        {
            SelectTab(watchWindow, 1);
            Settle();
            watch.ToggleChooseCoinsCommand.Execute(null);
            if (OnScreen(watchWindow, "Send.ChooseCoins") || watch.ChoosingCoins)
            {
                failed.Add($"watch-only: Choose coins on screen={OnScreen(watchWindow, "Send.ChooseCoins")}, opened={watch.ChoosingCoins}");
            }
        }
        finally
        {
            watchWindow.Close();
        }

        Expect(failed.Count == 0,
            "Choose coins ok: the coins of the account have tick boxes, only spendable ones can be ticked (frozen and maturing ones named and grayed), the summary follows and is masked with Hide amounts, a short total and an empty choice are refused before a build, a coin frozen since is unticked, closing or another account forgets the ticks, and watch-only has no list.",
            "Choose coins: " + string.Join("; ", failed));
    }

    /// <summary>Checks that ticked coins count as the user's own input. An outside payment request does not replace the
    /// form, and a sent payment (or a request the user chose to open) starts a fresh form with the list closed.</summary>
    private static void CheckChosenCoinsAreTheFormsOwn()
    {
        WalletViewModel vm = WalletCoins();
        vm.ToggleChooseCoinsCommand.Execute(null);
        vm.CoinChoices.Single(c => c.CanChoose).IsChosen = true;
        var request = new OutsidePayment(RequestLink('5'), CompanionCaller.Link, string.Empty);
        bool kept = vm.ApplyPaymentRequest(request) == PaymentOffer.FormInUse && vm.ChoosingCoins && vm.ChosenCoinsForCheck.Count == 1;
        bool chosenOpens = vm.ApplyPaymentRequest(request, userChose: true) == PaymentOffer.Shown && !vm.ChoosingCoins && vm.ChosenCoinsForCheck.Count == 0;
        Expect(kept && chosenOpens,
            "Chosen coins ok: coins ticked keep the form from an outside request, and opening one on purpose starts a fresh form with the list closed.",
            $"Chosen coins and requests: kept={kept}, opened on purpose clears={chosenOpens}");
    }

    /// <summary>Checks the coin sources in the review. Each coin's address is named by its label, or else by which address
    /// it is. The notice appears only for coins received at addresses with different labels; two coins at one label, or one
    /// coin, give none. Its words are the same whichever profile builds it (only the labels feed it), it states what could
    /// be guessed instead of a certainty, and it has no em dash.</summary>
    private static void CheckCoinSourceNames()
    {
        WalletViewModel vm = Wallet();
        vm.Accounts.Add(new AccountChoice(1, "Studio"));
        bool names = vm.CoinSourceName(0, 1) == "Lena (design work)" && vm.CoinSourceName(0, 0) == "Main address"
                     && vm.CoinSourceName(1, 0) == "Studio (account address)" && vm.CoinSourceName(2, 0) == "Account address"
                     && vm.CoinSourceName(0, 5) == "Subaddress #5";

        string Notice(params string[] n) => WalletViewModel.LinkNotice(WalletViewModel.GroupSources(n));
        bool quietForOne = Notice("Market stall", "Market stall").Length == 0 && Notice("Lena (design work)").Length == 0 && Notice().Length == 0;
        string two = Notice("Lena (design work)", "Market stall", "Lena (design work)");
        bool saysTwo = two.StartsWith("This payment spends coins that arrived at Lena (design work) and Market stall.", StringComparison.Ordinal)
                       && two.Contains("could compare what they know and guess", StringComparison.Ordinal)
                       && two.Contains("it is still possible", StringComparison.Ordinal);
        bool unlabeled = Notice("Subaddress #3", "Subaddress #5").Length > 0;
        string many = Notice("A", "B", "C", "D", "E", "F");
        bool capped = many.Contains("A, B, C, D and 2 others.", StringComparison.Ordinal);
        bool counts = WalletViewModel.GroupSources(["Market stall", "Lena (design work)", "Market stall"])
            .Select(s => s.Name + ":" + s.CountText).SequenceEqual(["Market stall:2 coins", "Lena (design work):1 coin"]);
        const char EmDash = (char)0x2014, EnDash = (char)0x2013;
        bool plain = !(two + many).Contains(EmDash, StringComparison.Ordinal) && !(two + many).Contains(EnDash, StringComparison.Ordinal);

        // The same labels in a wallet of another profile. A decoy has labels of its own, and the code path is shared.
        WalletProfile decoyProfile = SampleProfile();
        decoyProfile.Wallets[0].Name = "Daily (other)";
        WalletViewModel decoy = Fill(ProfileViewModel.ForPreview(decoyProfile).Start());
        vm.SetConfirmCoins(2, [vm.CoinSourceName(0, 1), vm.CoinSourceName(0, 2)], chosen: false);
        decoy.SetConfirmCoins(2, [decoy.CoinSourceName(0, 1), decoy.CoinSourceName(0, 2)], chosen: false);
        bool same = vm.ConfirmCoinsLinkNotice == decoy.ConfirmCoinsLinkNotice && vm.ConfirmCoinsLinkNotice.Length > 0
                    && vm.ConfirmCoinSources.SequenceEqual(decoy.ConfirmCoinSources);

        Expect(names && quietForOne && saysTwo && unlabeled && capped && counts && plain && same,
            "Coin sources ok: named by label, else by address kind; the notice only for different labels, phrased as a guess, capped at four names, the same for any profile.",
            $"Coin sources: names={names}, quiet for one label={quietForOne}, two labels said={saysTwo} ('{two}'), unlabeled differ={unlabeled}, capped={capped}, counts={counts}, plain={plain}, same in another profile={same}");
    }

    /// <summary>Checks that the review lists where its coins came in, says when the payment was built from chosen coins or
    /// when the coins could not be placed, and shows the notice for coins of different labels, closable and back on the
    /// next review. Cancel clears all of it.</summary>
    private static void CheckReviewNamesTheCoins(string outDir)
    {
        var failed = new List<string>();
        foreach (string theme in new[] { AppTheme.Dark, AppTheme.Light })
        {
            AppTheme.Apply(theme);
            string suffix = theme == AppTheme.Dark ? string.Empty : "-light";
            var vm = (WalletViewModel)WalletSendConfirm();
            vm.SetConfirmCoins(3, ["Lena (design work)", "Market stall", "Market stall"], chosen: true);
            vm.SendSummary = "Default priority · only the coins you picked · built and signed, not broadcast yet";
            Window window = ShowWallet(vm);
            try
            {
                SelectTab(window, 1);
                Settle();
                bool listed = OnScreen(window, "SendConfirm.Coins") && vm.ConfirmCoinSources.Count == 2
                              && vm.ConfirmCoinsNote == "Uses only the coins you picked." && OnScreen(window, "SendConfirm.CoinsLinked");
                SaveShot(window, outDir, "wallet-send-confirm-coins" + suffix);
                ScrollToEnd(window);
                Settle();
                SaveShot(window, outDir, "wallet-send-confirm-coins-end" + suffix);
                if (suffix.Length == 0)
                {
                    CheckAccessibleNames("wallet-send-confirm-coins", window);
                }

                Border notice = Find<Border>(window, "SendConfirm.CoinsLinked");
                CloseButtons.CloseButtonOf(notice)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                Settle();
                bool closed = !notice.IsVisible;
                vm.ShowSendConfirm = false;
                Settle();
                vm.ShowSendConfirm = true;
                Settle();
                bool back = notice.IsEffectivelyVisible && CloseButtons.CloseButtonOf(notice) is not null;

                vm.SetConfirmCoins(0, [], chosen: false);
                Settle();
                bool unknown = OnScreen(window, "SendConfirm.Coins") && vm.ConfirmCoinSources.Count == 0
                               && vm.ConfirmCoinsNote == "Xrypt could not work out which of your coins this payment spends." && !OnScreen(window, "SendConfirm.CoinsLinked");
                vm.SetConfirmCoins(2, ["Market stall"], chosen: false);
                bool unplaced = vm.ConfirmCoinsNote == "1 coin it spends is missing from the coins list." && vm.ConfirmCoinsLinkNotice.Length == 0;

                vm.CancelSendCommand.Execute(null);
                Settle();
                bool cleared = !vm.HasConfirmCoins && vm.ConfirmCoinSources.Count == 0 && vm.ConfirmCoinsLinkNotice.Length == 0 && vm.ConfirmCoinsNote.Length == 0;
                if (!listed || !closed || !back || !unknown || !unplaced || !cleared)
                {
                    failed.Add($"{theme}: listed={listed}, notice closes={closed}, back on the next review={back}, unknown said={unknown}, unplaced said={unplaced}, cleared on cancel={cleared}");
                }
            }
            finally
            {
                window.Close();
                AppTheme.Apply(AppTheme.Dark);
            }
        }

        Expect(failed.Count == 0,
            "Review coins ok: the coins' sources listed, chosen and unknown said, the different-labels notice closable and back on the next review, cleared on Cancel, in both themes.",
            "Review coins: " + string.Join("; ", failed));
    }
}
