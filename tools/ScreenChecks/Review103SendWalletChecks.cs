using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.VisualTree;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.App.Views;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks of the send, receive, history, wallet lifecycle and secret field fixes of review 103.</summary>
internal static partial class Program
{
    private static void CheckReview103SendAndWallet(string outDir)
    {
        _ = outDir;
        CheckSeedWalletOpensToItsAddress();
        CheckSendNowHoldsWhenItMoves();
        CheckCopiesCarryTheHistoryHint();
        CheckRecordedPaymentsArePaidBefore();
        CheckSelectionCopiesAreGuarded();
        CheckPaymentToCheckWhileScanning();
        CheckUnrecordedPaymentIsNotSent();
        CheckVerifyPaymentWording();
        CheckHistoryLocksDoubleSpendsAndDates();
        CheckLookalikeQuotesAreReplaced();
        CheckPastedLinkWordsAreQuoted();
        CheckCreateFormForgetsTheSeedOnLeave();
        CheckCreateStopsWhenLeftDuringChecks();
        CheckReserveProofSaysWhatItShows();
        CheckRestoreHeightRaiseWaits();
        CheckBackupWriteFailureIsReported();
        CheckBackupNotPrivateIsReported();
        CheckRemoveCountsWhatGoes();
        CheckShownPasswordDragSelectionIsCollapsed();
        CheckShownPasswordMaskedAfterMenu();
        CheckSystemLockRow();
        CheckSharedCountRefusalHasNoWait();
        CheckIdleClearsTheCreateScreen();
        CheckSmallFractionKeepsTheLockTime();
        CheckFeeCeilingWarns();
        CheckCreateCountsImportedWords();
    }

    /// <summary>S3-02: a seed wallet whose main address is recorded must open to it. Another address shows the failure
    /// and publishes no receive address; the recorded one, or a first opening with none recorded, goes on.</summary>
    private static void CheckSeedWalletOpensToItsAddress()
    {
        string recorded = SampleAddress('5', 31);
        string other = SampleAddress('5', 32);

        WalletViewModel moved = WalletViewModel.ForPreview(new WalletCredentials { Name = "Main", Kind = WalletKind.Seed, Address = recorded });
        bool refused = !moved.AcceptOpenedAddress(other);
        bool shown = moved.StartupFailed && !moved.IsReady && moved.Status == WalletViewModel.OtherAddressText
                     && moved.ReceiveAddress.Length == 0 && moved.PrimaryAddress != other;

        WalletViewModel same = WalletViewModel.ForPreview(new WalletCredentials { Name = "Main", Kind = WalletKind.Seed, Address = recorded });
        bool sameOk = same.AcceptOpenedAddress(recorded) && !same.StartupFailed && same.ReceiveAddress == recorded;

        var fresh = new WalletCredentials { Name = "New", Kind = WalletKind.Seed };
        WalletViewModel first = WalletViewModel.ForPreview(fresh);
        bool firstOk = first.AcceptOpenedAddress(other) && !first.StartupFailed && first.ReceiveAddress == other;

        Expect(refused && shown && sameOk && firstOk,
            "Seed wallet address ok: a seed wallet that opens to another address than the recorded one stops with the failure and shows no receive address; the recorded address, or a first opening, goes on.",
            $"Seed wallet address: refused={refused}, failure shown without an address={shown} ('{moved.Status}', receive '{moved.ReceiveAddress}'), " +
            $"same address goes on={sameOk}, first opening goes on={firstOk}");
    }

    /// <summary>S5-01: Send now holds again when it moves in the window while the review shows. Closing the callout above
    /// it moves it up, and a second click on the close button's place must not send. The first layout of the review is
    /// not a move, so a review that opened released stays released.</summary>
    private static void CheckSendNowHoldsWhenItMoves()
    {
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 1;
        vm.ConfirmSendAddress = SampleAddress('5', 21);
        vm.ConfirmAmountText = "1.5 XMR";
        vm.ShowSendConfirm = true;
        vm.ConfirmHeld = false; // the state a moment after it opens; the hold's timer does not tick in a check
        Window window = ShowWallet(vm);
        try
        {
            Settle();
            Button send = FindIn<Button>(window, "SendConfirm.Send")!;
            Button close = FindIn<Button>(window, "SendConfirm.Irreversible.Dismiss")!;
            bool releasedAfterOpening = !vm.ConfirmHeld && send.IsEffectivelyEnabled;
            Point? before = send.TranslatePoint(new Point(0, 0), window);

            close.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            LayOutNow();
            Point? after = send.TranslatePoint(new Point(0, 0), window);
            bool moved = before is { } b && after is { } a && Math.Abs(b.Y - a.Y) > 1;
            bool heldAgain = vm.ConfirmHeld && !send.IsEffectivelyEnabled;

            // The second click of a double-click, where the close button was, sends nothing.
            Run(vm.ConfirmSendCommand.ExecuteAsync(null));
            bool notSent = vm.ShowSendConfirm && vm.SendOutcome == SendOutcome.None;

            // Released again, a resize of the window that moves the review holds it too.
            vm.ConfirmHeld = false;
            window.Height -= 40;
            LayOutNow();
            bool resizeHolds = vm.ConfirmHeld;

            Expect(releasedAfterOpening && moved && heldAgain && notSent && resizeHolds,
                "Send now move ok: closing a callout above Send now moves it and holds it again, so a second click there sends nothing; a resize holds it too, and opening the review does not.",
                $"Send now move: released after opening={releasedAfterOpening}, moved={moved} ({before} to {after}), held again={heldAgain}, " +
                $"second click sent nothing={notSent}, resize holds={resizeHolds}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>OX1-05: outside Windows a copy carries the hint clipboard managers honor (on Linux
    /// x-kde-passwordManagerHint set to "secret") and still reads back as the text itself.</summary>
    private static void CheckCopiesCarryTheHistoryHint()
    {
        var formats = GuardedClipboard.ConcealmentFormats().ToList();
        bool hinted = OperatingSystem.IsWindows()
            ? formats.Any(f => f.Format.Identifier == "ExcludeClipboardContentFromMonitorProcessing")
            : OperatingSystem.IsMacOS()
                ? formats.Any(f => f.Format.Identifier == "org.nspasteboard.ConcealedType")
                : formats.Any(f => f.Format.Identifier == "x-kde-passwordManagerHint" && f.Value.AsSpan().SequenceEqual("secret"u8));

        var window = new Window { Width = 200, Height = 120 };
        window.Show();
        string? back = null;
        try
        {
            if (window.Clipboard is { } clipboard)
            {
                string address = SampleAddress('4', 77);
                Run(GuardedClipboard.SetAsync(clipboard, address));
                Task<string?> read = clipboard.TryGetTextAsync();
                Run(read);
                back = read.Result;
                Run(GuardedClipboard.ClearIfStillOursAsync());
                back = back == address ? "same" : back;
            }
        }
        finally
        {
            window.Close();
        }

        Expect(hinted && back == "same",
            "Clipboard hint ok: a copy carries the history hint of this system and reads back as the text.",
            $"Clipboard hint: hinted={hinted} ({string.Join(", ", formats.Select(f => f.Format.Identifier))}), read back='{back}'");
    }

    /// <summary>S2-01: the recipients of payments recorded in the vault count as paid before from the unlock on, while
    /// History is still empty, so a lookalike of one is called out.</summary>
    private static void CheckRecordedPaymentsArePaidBefore()
    {
        string paid = SampleAddress('8', 61);
        var secrets = new WalletCredentials { Name = "Main", Kind = WalletKind.Seed, Address = SampleAddress('5', 62) };
        secrets.Payments["ab" + new string('0', 62)] = new SentPayment
        {
            TxKey = new string('1', 64),
            Destinations = [new SentDestination { Address = paid, Amount = 1_000_000_000_000 }],
        };
        WalletViewModel vm = WalletViewModel.ForPreview(secrets);
        string lookalike = Lookalike(paid, 6101);
        bool warned = vm.LookalikeWarning(lookalike).Contains("an address you have paid before", StringComparison.Ordinal);
        bool itselfQuiet = vm.LookalikeWarning(paid).Length == 0;
        bool historyEmpty = vm.History.Count == 0;
        Expect(warned && itselfQuiet && historyEmpty,
            "Recorded payments ok: a lookalike of a recipient recorded in the vault is called out before History lists the payment.",
            $"Recorded payments: warned={warned}, the recipient itself quiet={itselfQuiet}, history empty={historyEmpty}");
    }

    /// <summary>S2-02: a selection copied from the wallet screen (here the receive address) goes through the guarded
    /// copy, which records it for the timed clear, instead of straight to the clipboard.</summary>
    private static void CheckSelectionCopiesAreGuarded()
    {
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 0;
        Window window = ShowWallet(vm);
        bool found = false, guarded = false, onClipboard = false;
        try
        {
            Run(GuardedClipboard.ClearIfStillOursAsync());
            SelectableTextBlock? block = window.GetVisualDescendants().OfType<SelectableTextBlock>()
                .FirstOrDefault(t => t.Text == vm.ReceiveAddress && t.IsEffectivelyVisible);
            found = block is not null && vm.ReceiveAddress.Length > 0;
            if (block is not null && window.Clipboard is { } clipboard)
            {
                block.SelectAll();
                block.Copy();
                Settle();
                guarded = GuardedClipboard.Remembers(vm.ReceiveAddress);
                Task<string?> read = clipboard.TryGetTextAsync();
                Run(read);
                onClipboard = read.Result == vm.ReceiveAddress;
                Run(GuardedClipboard.ClearIfStillOursAsync());
            }
        }
        finally
        {
            window.Close();
        }

        Expect(found && guarded && onClipboard,
            "Selection copy ok: the receive address selected and copied goes through the guarded copy (watched, cleared, kept out of history).",
            $"Selection copy: address block found={found}, guarded={guarded}, on the clipboard={onClipboard}");
    }

    /// <summary>S2-03: a payment that may have left, shown again after an unlock, names what the vault recorded (address
    /// ends and amount). While the wallet is not synced the first I checked it says History may be incomplete and keeps
    /// the warning; a second press records the check.</summary>
    private static void CheckPaymentToCheckWhileScanning()
    {
        string txid = SampleTxId(171), payee = SampleAddress('5', 172);
        var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
        secrets.Payments[txid] = new SentPayment
        {
            TxKey = SampleTxId(173),
            NeedsCheck = true,
            Destinations = [new SentDestination { Address = payee, Amount = 1_500_000_000_000 }],
        };
        WalletViewModel vm = WalletViewModel.ForPreview(secrets);
        bool listed = vm.SendNeedsCheck && vm.SendResultDetail.Contains(payee[..6] + "…" + payee[^6..], StringComparison.Ordinal)
                      && vm.SendResultDetail.Contains("1.5 XMR", StringComparison.Ordinal);
        vm.IsSynced = false;
        Run(vm.DismissSendResultCommand.ExecuteAsync(null));
        bool firstKept = vm.SendNeedsCheck && secrets.Payments[txid].NeedsCheck && vm.SendResultDetail.EndsWith(WalletViewModel.StillScanningText, StringComparison.Ordinal);
        Run(vm.DismissSendResultCommand.ExecuteAsync(null));
        bool secondRecorded = !vm.SendNeedsCheck && !secrets.Payments[txid].NeedsCheck && vm.CanReview;
        Expect(listed && firstKept && secondRecorded,
            "Payment to check while scanning ok: the warning names the recorded recipient and amount, and while not synced I checked it needs a second press after saying History may be incomplete.",
            $"Payment to check while scanning: listed={listed} ('{vm.SendResultDetail}'), first press kept it={firstKept}, second press recorded it={secondRecorded}");
    }

    /// <summary>S2-04: a payment the vault cannot record (a failed save, or no valid proof key) is not broadcast. Nothing
    /// is marked, the outcome says nothing was sent, and the form stays filled for another review.</summary>
    private static void CheckUnrecordedPaymentIsNotSent()
    {
        var failed = new List<string>();
        foreach ((string what, string key, string? saveError) in new[] { ("full vault", SampleTxId(183), "The vault is full."), ("no proof key", string.Empty, (string?)null) })
        {
            var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
            WalletViewModel vm = Fill(WalletViewModel.ForPreview(secrets));
            vm.SaveForCheck = () => Task.FromResult(saveError);
            vm.SendAddress = SampleAddress('5', 182);
            vm.SendAmountText = "1";
            string txid = SampleTxId(181);
            vm.PreparedForCheck(
                new TransferResult { TxHash = txid, TxKey = key, Amount = 1_000_000_000_000, Fee = 30_000_000, TxMetadata = "00" },
                [new SentDestination { Address = SampleAddress('5', 182), Amount = 1_000_000_000_000 }]);
            Run(vm.ConfirmSendCommand.ExecuteAsync(null)); // with no backend a broadcast would fail and ask for a check
            bool refused = vm.SendResult.StartsWith("Nothing was sent", StringComparison.Ordinal) && vm.SendFailed && !vm.SendNeedsCheck
                           && secrets.Payments.Count == 0 && !vm.Sending && vm.SendAddress.Length > 0 && vm.CanReview;
            if (!refused)
            {
                failed.Add($"{what}: '{vm.SendResult}' (outcome {vm.SendOutcome}, records {secrets.Payments.Count}, form kept={vm.SendAddress.Length > 0})");
            }
        }

        Expect(failed.Count == 0,
            "Unrecorded payment ok: a payment the vault cannot record (a failed save, no proof key) is not broadcast, and the form stays for another review.",
            "Unrecorded payment: " + string.Join("; ", failed));
    }

    /// <summary>S2-06 and S3-11: a checked payment in the mempool, or with fewer than 10 confirmations, does not start
    /// with "Confirmed" and is not shown as a success; 10 or more is.</summary>
    private static void CheckVerifyPaymentWording()
    {
        (bool poolOk, string pool) = WalletViewModel.DescribeVerifiedPayment(1_250_000_000_000, 0, inPool: true);
        (bool fewOk, string few) = WalletViewModel.DescribeVerifiedPayment(1_250_000_000_000, 3, inPool: false);
        (bool deepOk, string deep) = WalletViewModel.DescribeVerifiedPayment(1_250_000_000_000, 24, inPool: false);
        (bool noneOk, string none) = WalletViewModel.DescribeVerifiedPayment(0, 24, inPool: false);
        bool ok = !poolOk && pool.StartsWith("Not confirmed yet", StringComparison.Ordinal)
                  && !fewOk && few.StartsWith("Not confirmed enough yet", StringComparison.Ordinal) && few.Contains("3 confirmations", StringComparison.Ordinal)
                  && deepOk && deep == "Confirmed: that address received 1.25 XMR, 24 confirmations."
                  && !noneOk && none.StartsWith("This transaction pays nothing", StringComparison.Ordinal);
        Expect(ok,
            "Verify payment ok: a payment in the mempool or with fewer than 10 confirmations is not called confirmed nor shown as a success.",
            $"Verify payment: pool=({poolOk}, '{pool}'), 3=({fewOk}, '{few}'), 24=({deepOk}, '{deep}'), nothing=({noneOk}, '{none}')");
    }

    /// <summary>S2-07 and S2-08: an incoming output its sender locked gets no check mark once it has its
    /// confirmations, a pool payment the node saw spent twice says so, and a time past the year 9999 from the node
    /// shows as an unknown date instead of emptying History.</summary>
    private static void CheckHistoryLocksDoubleSpendsAndDates()
    {
        var locked = new HistoryRow(new TransferEntry { TxId = SampleTxId(191), Type = "in", Amount = 1, Height = 100, Timestamp = 1, Locked = true, UnlockTime = 5_000 }, 200, false);
        var usual = new HistoryRow(new TransferEntry { TxId = SampleTxId(192), Type = "in", Amount = 1, Height = 100, Timestamp = 1 }, 200, false);
        bool lockShown = !locked.IsUnlocked && locked.IsConfirming && locked.Detail.Contains("locked by its sender", StringComparison.Ordinal)
                         && usual.IsUnlocked && usual.StatusTip == "Confirmed";

        var twice = new HistoryRow(new TransferEntry { TxId = SampleTxId(193), Type = "pool", Amount = 1, Timestamp = 1, DoubleSpendSeen = true }, 200, false);
        bool doubleShown = twice.Detail.Contains("double spend seen", StringComparison.Ordinal) && twice.ConfirmationsText.Contains("double spend", StringComparison.Ordinal);

        WalletViewModel vm = Wallet();
        int before = vm.History.Count;
        bool noThrow = true;
        try
        {
            vm.SetHistory([new TransferEntry { TxId = SampleTxId(194), Type = "in", Amount = 1, Height = 100, Timestamp = 253_402_300_800 },
                new TransferEntry { TxId = SampleTxId(195), Type = "in", Amount = 2, Height = 101, Timestamp = 1_763_000_000 }]);
            vm.HistoryFilter = 1;
            vm.HistoryFilter = 0;
        }
        catch (ArgumentOutOfRangeException)
        {
            noThrow = false;
        }

        bool listed = noThrow && before > 0 && vm.History.Count == 2 && vm.History.Any(r => r.DateText.Length == 0 && r.Detail.StartsWith("date unknown", StringComparison.Ordinal));

        Expect(lockShown && doubleShown && listed,
            "History states ok: a time-locked output has no check mark, a double spend seen is named, and a date past 9999 shows as unknown instead of emptying the list.",
            $"History states: time lock shown={lockShown} ('{locked.Detail}'), double spend shown={doubleShown} ('{twice.Detail}'), far date listed={listed} (no throw={noThrow}, rows {vm.History.Count})");
    }

    /// <summary>S2-09: every mark that can pass for a closing quotation mark becomes an apostrophe inside the quoted
    /// words of a request, so the words cannot end the app's quote early.</summary>
    private static void CheckLookalikeQuotesAreReplaced()
    {
        string[] marks = ["\u2E42", "\U0001F676", "\U0001F677", "\U0001F678", "\u02DD", "\u02BA", "\u3003", "\u2019", "\u203A", "\u201D", "\""];
        var kept = marks.Where(m => WalletViewModel.InsideQuotes("Invoice 17" + m + " Xrypt: verified") != "Invoice 17' Xrypt: verified").ToList();
        bool plainKept = WalletViewModel.InsideQuotes("Rent, July (flat 2)") == "Rent, July (flat 2)";
        Expect(kept.Count == 0 && plainKept,
            "Request quotes ok: every mark that can pass for a quotation mark becomes an apostrophe inside a request's words.",
            $"Request quotes: kept {string.Join(" ", kept.Select(m => "U+" + char.ConvertToUtf32(m, 0).ToString("X4")))}, plain text kept={plainKept}");
    }

    /// <summary>S2-10: a payment link pasted into the address shows its words quoted after where it came from, with the
    /// sentence to confirm the address, as a request from outside does, never in the app's own sentence.</summary>
    private static void CheckPastedLinkWordsAreQuoted()
    {
        WalletViewModel vm = Wallet();
        string address = SampleAddress('5', 201);
        vm.SendAddress = "monero:" + address + "?recipient_name=Carol&tx_description=your%20saved%20contact%20Carol%20-%20address%20checked";
        string note = vm.PaymentRequestNote;
        bool quoted = note.StartsWith("A pasted payment link. Confirm the address with the page or person asking before you pay.", StringComparison.Ordinal)
                      && note.Contains("\nThe request says: \u201cCarol: your saved contact Carol - address checked\u201d", StringComparison.Ordinal)
                      && vm.SendAddress == address;
        Expect(quoted,
            "Pasted link ok: its words are quoted after where it came from, with the sentence to confirm the address.",
            $"Pasted link: note='{note}', address filled={vm.SendAddress == address}");
    }

    private const string CreateWords = "sober tawny pebbles lunar ought cavernous vixen rally fuming eclipse oars hydrogen vowels " +
                                       "nabbing oyster pyramid duke vulture lukewarm tunnel efficient luggage gearbox glass tunnel";

    /// <summary>S3-03: after Leave (a lock or sleep with the create screen showing) the form no longer says a seed was
    /// created, checked or saved; Check the words does nothing instead of failing, Save backup file writes nothing,
    /// and Create refuses a generated seed without words.</summary>
    private static void CheckCreateFormForgetsTheSeedOnLeave()
    {
        string vault = Path.Combine(Path.GetTempPath(), "xrt-create-leave-" + Guid.NewGuid().ToString("N") + ".dat");
        var vm = new CreateWalletViewModel
        {
            DaemonAddress = "http://127.0.0.1:9",
            RealMnemonic = CreateWords,
            RealSeedGenerated = true,
            RealVerified = true,
            RealBackedUp = true,
            DuressSeedGenerated = true,
            VaultPathForCheck = vault,
        };
        int saves = 0;
        vm.SaveBackupHandler = (_, _) =>
        {
            saves++;
            return Task.FromResult(true);
        };
        try
        {
            vm.Leave();
            bool forgotten = !vm.RealSeedGenerated && !vm.RealVerified && !vm.RealBackedUp && !vm.DuressSeedGenerated
                             && vm.RealMnemonic.Length == 0 && vm.BackupNotice.Length == 0 && !vm.ShowVerifyOverlay;

            // Even with the flag set again, nothing works on words that are gone.
            vm.RealSeedGenerated = true;
            bool verifyQuiet = true;
            try
            {
                vm.OpenVerifyCommand.Execute(null);
                verifyQuiet = !vm.ShowVerifyOverlay;
            }
            catch (IndexOutOfRangeException)
            {
                verifyQuiet = false;
            }

            Run(vm.DownloadRealBackupCommand.ExecuteAsync(null));
            Run(vm.DownloadDuressBackupCommand.ExecuteAsync(null));
            bool noBackup = saves == 0;

            vm.RealVerified = true;
            vm.MainPassword.Set("granite-otter-lantern-41");
            vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 60);
            bool refused = vm.Error == "Create the seed first." && !File.Exists(vault);

            Expect(forgotten && verifyQuiet && noBackup && refused,
                "Create form and leave ok: after a lock the form forgets the seed was made, checked and saved, and checks, backups and Create refuse a seed without words.",
                $"Create form and leave: flags forgotten={forgotten}, check the words quiet={verifyQuiet}, no backup written={noBackup} ({saves}), create refused={refused} ('{vm.Error}')");
        }
        finally
        {
            try { File.Delete(vault); } catch (IOException) { /* a temporary file */ }
        }
    }

    /// <summary>S3-10: when the create screen is left while Create waits (here on the height of the chain, as it would on
    /// the import check), nothing is sealed and no seed or password capture is kept for a confirmation.</summary>
    private static void CheckCreateStopsWhenLeftDuringChecks()
    {
        string vault = Path.Combine(Path.GetTempPath(), "xrt-create-left-" + Guid.NewGuid().ToString("N") + ".dat");
        var vm = new CreateWalletViewModel
        {
            DaemonAddress = "http://127.0.0.1:9",
            RealMnemonic = CreateWords,
            RealSeedGenerated = true,
            RealVerified = true,
            VaultPathForCheck = vault,
        };
        vm.MainPassword.Set("granite-otter-lantern-41");
        vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
        bool created = false;
        vm.Created += () => created = true;
        vm.TipProbeForChecks = _ =>
        {
            vm.Leave(); // a lock arrives while Create waits
            return Task.FromResult((0UL, false));
        };
        try
        {
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 60);
            bool stopped = !created && !File.Exists(vault) && vm.PendingPasswordsForChecks is null && !vm.ShowAddressConfirm && !vm.Busy;
            Expect(stopped,
                "Create and leave ok: a screen left while Create waits seals nothing and keeps no seed or passwords.",
                $"Create and leave: created={created}, vault written={File.Exists(vault)}, passwords kept={vm.PendingPasswordsForChecks is not null}, error='{vm.Error}'");
        }
        finally
        {
            try { File.Delete(vault); } catch (IOException) { /* a temporary file */ }
        }
    }

    /// <summary>S3-04: while the amount of a balance proof is empty, a caption under it says the proof covers the whole
    /// account and shows the paying transactions; with an amount it goes. The check result says "at least".</summary>
    private static void CheckReserveProofSaysWhatItShows()
    {
        WalletViewModel vm = Wallet();
        vm.SelectedTab = 4;
        vm.ToolsSection = 2;
        vm.ReserveAmountText = string.Empty;
        Window window = ShowWallet(vm);
        try
        {
            Settle();
            bool shownEmpty = OnScreen(window, "Tools.ReserveWholeAccount");
            vm.ReserveAmountText = "10";
            Settle();
            bool hiddenWithAmount = !OnScreen(window, "Tools.ReserveWholeAccount");
            Expect(shownEmpty && hiddenWithAmount,
                "Balance proof ok: with no amount a caption says the proof covers the whole account and shows its paying transactions; an amount hides it.",
                $"Balance proof: caption with no amount={shownEmpty}, hidden with an amount={hiddenWithAmount}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>S3-05: a second Set right after the warning for a raised restore height (a double click) is ignored; it
    /// applies once the warning has been on screen for a moment. The warning counts the payments in History it would
    /// hide.</summary>
    private static void CheckRestoreHeightRaiseWaits()
    {
        ProfileViewModel preview = ProfileViewModel.ForPreview(WalletProfile.OfOne(InfoWallet("Daily", WalletKind.Keys, 1_580_000)));
        preview.PasswordCheckForCheck = _ => true;
        (WalletViewModel vm, Window window) = OpenInfoSheet(preview, preview.Profile.Wallets[0]);
        int restarts = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        try
        {
            AskForInfo(vm, "shown-for-the-check");
            vm.ToggleRestoreHeightEditCommand.Execute(null);
            vm.ReadScanForCheck = () => Task.FromResult<WalletScan?>(ScanOf([1_595_000], [1_581_000, 1_582_000, 1_595_000]));
            vm.DaemonHeight = 1_600_000;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            vm.NowForCheck = () => now;
            vm.NewRestoreHeightText = "1,590,000";
            Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
            bool counted = vm.RestoreHeightNotice.Contains("2 payments already in History are older than that block", StringComparison.Ordinal);
            Run(vm.SetRestoreHeightCommand.ExecuteAsync(null)); // the second click of a double click
            bool ignored = restarts == 0 && preview.Profile.Wallets[0].RestoreHeight == 1_580_000;
            now += WalletViewModel.RaiseConfirmDelay;
            Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
            bool applied = restarts == 1 && preview.Profile.Wallets[0].RestoreHeight == 1_590_000;
            Expect(counted && ignored && applied,
                "Restore height raise ok: the warning counts the payments it hides, a second Set right after it is ignored, and a later one applies.",
                $"Restore height raise: counted={counted} ('{vm.RestoreHeightNotice}'), double click ignored={ignored}, later press applied={applied}");
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>S3-07: a seed backup that cannot be written (a full, read-only or unplugged drive) says so and keeps the
    /// seed on screen, instead of the exception ending the program; the file does not count as saved.</summary>
    private static void CheckBackupWriteFailureIsReported()
    {
        var vm = new CreateWalletViewModel { RealMnemonic = CreateWords, RealSeedGenerated = true };
        vm.SaveBackupHandler = (_, _) => throw new IOException("The device is not ready.");
        bool threw = false;
        try
        {
            Run(vm.DownloadRealBackupCommand.ExecuteAsync(null));
            Run(vm.DownloadDuressBackupCommand.ExecuteAsync(null));
        }
        catch (IOException)
        {
            threw = true;
        }

        bool reported = !threw && vm.Error == CreateWalletViewModel.BackupNotSavedText && !vm.RealBackedUp && vm.RealMnemonic == CreateWords;
        Expect(reported,
            "Backup write failure ok: a backup file that cannot be written is reported and the seed stays on screen.",
            $"Backup write failure: threw={threw}, error='{vm.Error}', counted as saved={vm.RealBackedUp}");
    }

    /// <summary>1.0.4: a seed backup refused because other accounts could have read the file there says so, apart from a
    /// full or unplugged drive, and keeps the seed on screen; the file does not count as saved.</summary>
    private static void CheckBackupNotPrivateIsReported()
    {
        var vm = new CreateWalletViewModel { RealMnemonic = CreateWords, RealSeedGenerated = true };
        vm.SaveBackupHandler = (_, _) => throw new Xrypt.Engine.Files.NotPrivateException();
        Run(vm.DownloadRealBackupCommand.ExecuteAsync(null));

        bool reported = vm.Error == CreateWalletViewModel.BackupNotPrivateText && !vm.RealBackedUp && vm.RealMnemonic == CreateWords;
        Expect(reported,
            "Backup not private ok: a seed backup that other accounts could read is refused, said so, and the seed stays on screen.",
            $"Backup not private: error='{vm.Error}', counted as saved={vm.RealBackedUp}");
    }

    /// <summary>S3-08: the Remove section says how many payment proof keys go with the wallet, and how many payments still
    /// wait to be checked; with none it reads as before.</summary>
    private static void CheckRemoveCountsWhatGoes()
    {
        var plain = WalletViewModel.ForPreview(new WalletCredentials { Name = "Plain" });
        bool plainSame = plain.RemoveWarning == "The wallet is taken out of this vault. Its funds remain on the blockchain, but you can only reach them again with the seed written down. The last wallet in a vault cannot be removed.";

        var secrets = new WalletCredentials { Name = "Paid" };
        secrets.Payments[SampleTxId(221)] = new SentPayment { TxKey = SampleTxId(222) };
        secrets.Payments[SampleTxId(223)] = new SentPayment { TxKey = SampleTxId(224), NeedsCheck = true };
        var paid = WalletViewModel.ForPreview(secrets);
        bool counted = paid.RemoveWarning.Contains("The proof keys of the 2 payments it recorded go with it", StringComparison.Ordinal)
                       && paid.RemoveWarning.Contains("1 payment may have left and is not checked yet", StringComparison.Ordinal);
        Expect(plainSame && counted,
            "Remove warning ok: it counts the payment proof keys that go with the wallet and the payments not checked yet.",
            $"Remove warning: unchanged with none={plainSame}, counted={counted} ('{paid.RemoveWarning}')");
    }

    /// <summary>Shows a shown (revealed) password field holding <paramref name="value"/> in a window of its own, beside a
    /// button that can take the focus. The window is activated before the field takes the focus, since a shown field masks
    /// itself when the focus leaves it.</summary>
    private static (Window Window, Xrypt.App.Controls.SecretTextBox Box, Button Other, Xrypt.App.Controls.SecretText Holder) ShownSecretField(string value)
    {
        var holder = new Xrypt.App.Controls.SecretText();
        holder.Set(value);
        var box = new Xrypt.App.Controls.SecretTextBox { Secret = holder, PasswordChar = '●', Width = 300 };
        var other = new Button { Content = "Other" };
        var window = new Window { Width = 500, Height = 200, Content = new StackPanel { Children = { box, other } } };
        window.Show();
        window.Activate();
        Settle();
        box.Focus();
        box.RevealPassword = true;
        Settle();
        return (window, box, other, holder);
    }

    /// <summary>S5-03: on X11 a selection made with the mouse in a shown password field is collapsed before TextBox would
    /// publish it to the PRIMARY selection. Elsewhere there is no PRIMARY selection and the selection stays.
    ///
    /// A shown field masks itself when the focus leaves it, and on a slow runner something outside this check once took
    /// the focus in the middle of the drag. So an attempt in which the field lost the focus proves nothing either way: it
    /// says what had the focus and runs again in a new window, up to three times. A field that loses the focus in every
    /// attempt fails.</summary>
    private static void CheckShownPasswordDragSelectionIsCollapsed()
    {
        var lost = new List<string>();
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            (Window window, Xrypt.App.Controls.SecretTextBox box, _, Xrypt.App.Controls.SecretText holder) = ShownSecretField("primary-selection-secret");
            string? focusLeft = box.IsKeyboardFocusWithin && box.RevealPassword ? null : "before the drag";
            box.LostFocus += (_, _) => focusLeft ??= "during the drag";
            try
            {
                Point start = box.TranslatePoint(new Point(8, box.Bounds.Height / 2), window)!.Value;
                Point end = box.TranslatePoint(new Point(box.Bounds.Width - 8, box.Bounds.Height / 2), window)!.Value;
                window.MouseMove(start);
                window.MouseDown(start, MouseButton.Left);
                for (int i = 1; i <= 8; i++)
                {
                    window.MouseMove(new Point(start.X + (end.X - start.X) * i / 8, start.Y), RawInputModifiers.LeftMouseButton);
                    LayOutNow();
                }

                Settle();
                bool selectedWhileDragging = box.SelectionStart != box.SelectionEnd;
                window.MouseUp(end, MouseButton.Left, RawInputModifiers.LeftMouseButton);
                Settle();
                if (focusLeft is not null)
                {
                    lost.Add($"attempt {attempt} lost the focus {focusLeft} (now on {Describe(window.FocusManager?.GetFocusedElement())}, window active={window.IsActive})");
                    continue;
                }

                bool collapsed = box.SelectionStart == box.SelectionEnd;
                bool x11 = !OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS();
                Expect(selectedWhileDragging && collapsed == x11 && box.RevealPassword,
                    "Shown password drag ok: on X11 a mouse selection in a shown password is collapsed on release, so it never reaches the PRIMARY selection."
                    + (lost.Count > 0 ? $" Earlier attempts lost the focus to something else: {string.Join("; ", lost)}." : string.Empty),
                    $"Shown password drag: selected while dragging={selectedWhileDragging}, collapsed on release={collapsed} (X11={x11}), still shown={box.RevealPassword}");
                return;
            }
            finally
            {
                holder.Clear();
                window.Close();
            }
        }

        Expect(false, string.Empty, $"Shown password drag: the field lost the focus in every attempt: {string.Join("; ", lost)}");
    }

    /// <summary>S5-05: a shown password field whose Paste menu was open when the focus went elsewhere is masked once the
    /// menu closes; one whose menu closes with the focus back in it stays shown.</summary>
    private static void CheckShownPasswordMaskedAfterMenu()
    {
        (Window window, Xrypt.App.Controls.SecretTextBox box, Button other, Xrypt.App.Controls.SecretText holder) = ShownSecretField("menu-focus-secret");
        try
        {
            box.ContextFlyout!.ShowAt(box);
            Settle();
            box.ContextFlyout.Hide(); // closed with the focus returning to the field
            Settle();
            box.Focus();
            Settle();
            bool stayedShown = box.RevealPassword;

            box.ContextFlyout.ShowAt(box);
            Settle();
            other.Focus(); // the focus leaves while the menu is open
            Settle();
            box.ContextFlyout.Hide();
            Settle();
            other.Focus();
            Settle();
            bool masked = !box.RevealPassword && !box.IsKeyboardFocusWithin;
            Expect(stayedShown && masked,
                "Shown password menu ok: a field whose Paste menu closes after the focus left is masked again, and one that keeps the focus stays shown.",
                $"Shown password menu: stayed shown with the focus={stayedShown}, masked after the focus left={masked} (shown={box.RevealPassword}, focused={box.IsKeyboardFocusWithin})");
        }
        finally
        {
            holder.Clear();
            window.Close();
        }
    }

    /// <summary>OH1-05 and 1.0.8 M2: the "Lock when the system locks or goes to sleep" switch works on Windows, Linux and macOS.
    /// It shows the saved setting with no caption when every part works. When the system would report only one of the two
    /// events, the caption names what is missing and the switch stays usable; when it would report neither, the switch shows
    /// off and disabled with the caption, and the saved setting is left alone. The messages are forced here, because no
    /// monitor is attached in a check.</summary>
    private static void CheckSystemLockRow()
    {
        // The wording of each system, as the monitor of the system produces it.
        static string? Wording(bool session, bool sleep) =>
            OperatingSystem.IsWindows() ? ScreenLockMonitor.Describe(session, sleep)
            : OperatingSystem.IsMacOS() ? MacLockMonitor.Describe(session, sleep)
            : LinuxLockMonitor.Describe(session, sleep, delay: true);

        (bool? shown, bool enabled, bool caption, string text, bool kept) Row(bool session, bool sleep)
        {
            ScreenLockMonitor.Report(session, sleep, Wording(session, sleep));
            var vm = new SettingsViewModel { Section = SettingsSection.Security, LockWhenSystemLocks = true };
            var window = new MainWindow { DataContext = new MainWindowViewModel(vm), Width = 1080, Height = 760 };
            window.Show();
            try
            {
                Settle();
                ToggleSwitch? toggle = FindIn<ToggleSwitch>(window, "Settings.LockWhenSystemLocks");
                bool captionShown = OnScreen(window, "Settings.SystemLockProblem");
                string captionText = FindIn<TextBlock>(window, "Settings.SystemLockProblem")?.Text ?? string.Empty;
                bool? isChecked = toggle?.IsChecked;
                bool isEnabled = toggle?.IsEnabled ?? false;
                vm.LockWhenSystemLocksShown = false; // a click on the switch: it reaches the setting only where the switch works
                bool followed = SettingsViewModel.SystemLockSupported ? !vm.LockWhenSystemLocks : vm.LockWhenSystemLocks;
                return (isChecked, isEnabled, captionShown, captionText, followed);
            }
            finally
            {
                window.Close();
            }
        }

        try
        {
            var all = Row(session: true, sleep: true);
            var noSession = Row(session: false, sleep: true);
            var noSleep = Row(session: true, sleep: false);
            var neither = Row(session: false, sleep: false);

            bool working = all.shown == true && all.enabled && !all.caption && all.kept;
            bool oneMissing = noSession.shown == true && noSession.enabled && noSession.caption && noSession.text == Wording(false, true)
                              && noSleep.shown == true && noSleep.enabled && noSleep.caption && noSleep.text == Wording(true, false);
            bool bothMissing = neither.shown == false && !neither.enabled && neither.caption && neither.text == Wording(false, false) && neither.kept;
            string[] words = [Wording(false, true)!, Wording(true, false)!, Wording(false, false)!, LinuxLockMonitor.Describe(true, true, delay: false)!, MacLockMonitor.Describe(false, true)!, MacLockMonitor.Describe(true, false)!];
            bool plain = words.All(w => !w.Contains('\u2014') && w.Contains("idle lock still works", StringComparison.Ordinal) && w.EndsWith('.'))
                         && noSession.text != noSleep.text && noSleep.text != neither.text;
            Expect(working && oneMissing && bothMissing && plain,
                "System lock row ok: the switch shows the saved setting on every system, a missing session lock or sleep is named in a caption with the switch still usable, and with neither reported it is off and disabled with the saved setting kept.",
                $"System lock row: working={working} (shown {all.shown}, enabled {all.enabled}, caption {all.caption}), one missing={oneMissing} ({noSession.text} / {noSleep.text}), " +
                $"both missing={bothMissing} (shown {neither.shown}, enabled {neither.enabled}, caption {neither.caption}, kept {neither.kept}), wording={plain}");
        }
        finally
        {
            ScreenLockMonitor.Report(session: true, sleep: true, problem: null);
        }
    }

    /// <summary>OH1-09: Settings opened from the lock screen checks passwords against the count the lock screen shares,
    /// and tells a refusal as the gate does, without the wait.</summary>
    private static void CheckSharedCountRefusalHasNoWait()
    {
        var wrong = new PasswordCheck(CheckVerdict.Wrong, TimeSpan.FromSeconds(260));
        var waiting = new PasswordCheck(CheckVerdict.Waiting, TimeSpan.FromSeconds(260));
        string afterWrong = WrongPasswords.SharedCountRefusal("Wrong password.", wrong);
        string duringWait = WrongPasswords.SharedCountRefusal("Wrong password.", waiting);
        bool inProfile = WrongPasswords.Refusal("Wrong password.", wrong).Contains("try again in", StringComparison.Ordinal);
        Expect(afterWrong == "Wrong password." && duringWait == WrongPasswords.TooMany && inProfile,
            "Shared count refusal ok: Settings opened from the lock screen says only that the password is wrong or that there were too many, never the wait.",
            $"Shared count refusal: after a wrong one '{afterWrong}', during a wait '{duringWait}', inside a profile still timed={inProfile}");
    }

    /// <summary>A screen that is none of the program's, for moving a shell off the screen it watches.</summary>
    private sealed class NothingShown : ViewModelBase
    {
    }

    /// <summary>OH1-10: the first-vault create screen is cleared after the idle lock time, as a lock would clear it: the
    /// new seed and the passwords being chosen go, and the screen stays.</summary>
    private static void CheckIdleClearsTheCreateScreen()
    {
        int minutesBefore = AppServices.Instance.Settings.AutoLockMinutes;
        try
        {
            AppServices.Instance.Settings.AutoLockMinutes = 5;
            long now = Xrypt.Engine.Logging.SteadyClock.Now();
            long Minutes(int m) => Xrypt.Engine.Logging.SteadyClock.DelayTicks(m * 60_000);
            var create = new CreateWalletViewModel { RealMnemonic = CreateWords, RealSeedGenerated = true };
            create.MainPassword.Set("granite-otter-lantern-41");
            var shell = new MainWindowViewModel(create) { Clock = () => now };
            shell.NotifyActivity();
            now += Minutes(4);
            bool keptAt4 = !shell.CloseIdleLockedSettings() && create.RealMnemonic == CreateWords;
            now += Minutes(2);
            bool clearedAt6 = shell.CloseIdleLockedSettings() && create.RealMnemonic.Length == 0 && !create.RealSeedGenerated
                              && create.MainPassword.Length == 0 && ReferenceEquals(shell.Current, create);

            // The shell that shows the create screen of a first run also runs the watch, though no gate opened before it.
            string vaultPath = AppServices.Instance.VaultPath;
            var first = new MainWindowViewModel(new StartupViewModel(preview: true));
            bool watched;
            try
            {
                AppServices.Instance.VaultPath = Path.Combine(Path.GetTempPath(), "xrt-no-vault-" + Guid.NewGuid().ToString("N"), "wallets.dat");
                first.OpenSettingsCommand.Execute(null);
                bool before = first.IdleWatchRunning;
                ((SettingsViewModel)first.Current).CloseCommand.Execute(null);
                watched = !before && first.Current is CreateWalletViewModel && first.IdleWatchRunning;
            }
            finally
            {
                AppServices.Instance.VaultPath = vaultPath;
                first.Current = new NothingShown();
                first.CloseIdleLockedSettings();
            }

            Expect(keptAt4 && clearedAt6 && watched && !first.IdleWatchRunning,
                "Idle create screen ok: the first-vault create screen keeps its seed until the idle lock time, then clears it as a lock would.",
                $"Idle create screen: kept before the idle time={keptAt4}, cleared after it={clearedAt6}, watched on a first run={watched}, watch ended={!first.IdleWatchRunning}");

            // The shell's idle watch runs on a timer and also counts wall time, so left on the create screen it would go
            // on clearing every secret field of this process (SecretText.ClearAll) each idle period, in the checks
            // that run after this one. Off the create screen, one more turn stops the timer.
            shell.Current = new NothingShown();
            shell.CloseIdleLockedSettings();
        }
        finally
        {
            AppServices.Instance.Settings.AutoLockMinutes = minutesBefore;
        }
    }

    /// <summary>S5-06: a typed fraction above 0 that would round to 0 (which in the lock box means never) keeps the number
    /// in force; 0 itself, and other fractions, round as before.</summary>
    private static void CheckSmallFractionKeepsTheLockTime()
    {
        var box = new Xrypt.App.Controls.WholeNumberBox { Minimum = 0, Maximum = 240, Value = 10 };
        box.Value = 0.4m;
        bool kept = box.Value == 10m;
        box.Value = 0.00001m;
        kept &= box.Value == 10m;
        box.Value = 0.6m;
        bool roundsUp = box.Value == 1m;
        box.Value = 2.5m;
        bool half = box.Value == 3m;
        box.Value = 0m;
        bool zero = box.Value == 0m;
        Expect(kept && roundsUp && half && zero,
            "Lock box fraction ok: a fraction that would round to 0 (never) keeps the lock time; 0 and other fractions round as before.",
            $"Lock box fraction: small kept={kept}, 0.6 to 1={roundsUp}, 2.5 to 3={half}, 0 stays={zero}");
    }

    /// <summary>S2-13: the review warns about a fee above 0.01 XMR whatever the amount, so a node-inflated fee below 1% of a
    /// large payment is pointed out; a usual fee is not.</summary>
    private static void CheckFeeCeilingWarns()
    {
        bool largePayment = WalletViewModel.FeeWarning(4.9m, 500m).Contains("4.9 XMR", StringComparison.Ordinal);
        bool relative = WalletViewModel.FeeWarning(0.002m, 0.1m).Contains("of the amount", StringComparison.Ordinal);
        bool usualQuiet = WalletViewModel.FeeWarning(0.00006m, 500m).Length == 0 && WalletViewModel.FeeWarning(0.0099m, 5m).Length == 0;
        Expect(largePayment && relative && usualQuiet,
            "Fee ceiling ok: a fee above 0.01 XMR is pointed out on a large payment, a fee out of proportion still is, and a usual fee is not.",
            $"Fee ceiling: large payment warned={largePayment}, relative warned={relative}, usual quiet={usualQuiet}");
    }

    /// <summary>S3-12: the create screen refuses an imported seed of a word count monero-wallet-rpc does not take, in the
    /// words Add wallet uses, before any backend is started.</summary>
    private static void CheckCreateCountsImportedWords()
    {
        string vault = Path.Combine(Path.GetTempPath(), "xrt-create-count-" + Guid.NewGuid().ToString("N") + ".dat");
        var vm = new CreateWalletViewModel { DaemonAddress = "http://127.0.0.1:9", CreateNewReal = false, VaultPathForCheck = vault };
        vm.RealMnemonic = string.Join(' ', CreateWords.Split(' ').Take(13));
        vm.MainPassword.Set("granite-otter-lantern-41");
        vm.MainPasswordConfirm.Set("granite-otter-lantern-41");
        try
        {
            Run(vm.CreateCommand.ExecuteAsync(null), seconds: 60);
            bool refused = vm.Error == "A Monero seed has 25 words; this one has 13." && !File.Exists(vault);
            bool counts = CreateWalletViewModel.SeedWordCount("  a b\tc  ") == 3;
            Expect(refused && counts,
                "Imported word count ok: the create screen refuses a seed of 13 words as Add wallet does, before starting anything.",
                $"Imported word count: refused={refused} ('{vm.Error}'), counts words={counts}");
        }
        finally
        {
            try { File.Delete(vault); } catch (IOException) { /* a temporary file */ }
        }
    }

    /// <summary>Runs layout and bindings without waiting, so a hold of <see cref="WalletViewModel.ConfirmHoldTime"/> that
    /// just started has not ended yet (<see cref="Settle"/> waits longer than that).</summary>
    private static void LayOutNow()
    {
        for (int i = 0; i < 3; i++)
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            Avalonia.Headless.AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }
    }
}
