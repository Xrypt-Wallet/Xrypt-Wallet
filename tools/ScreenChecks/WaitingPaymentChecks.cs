using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks what the wallet screen says about a payment that waits for its block or whose broadcast was cut off, so
/// that nobody pays a second time because the first payment looks missing.</summary>
internal static partial class Program
{
    private static void CheckWaitingPayments()
    {
        CheckWaitingPaymentIsShownAsSent();
        CheckListedPaymentShowsTheRecordedAmount();
        CheckOnePressNeedsAListedPayment();
        CheckPaymentToCheckNamesItsAccount();
        CheckReviewRecordsThePayingAccount();
        CheckFailedSendMaxNamesWhatMayHaveLeft();
        CheckCutOffSendMaxKeepsOnlyWhatMayHaveLeft();
        CheckLockBeforeTheFirstBroadcastSendsNothing();
        CheckProofKeyBelongsToItsTransaction();
        CheckLastSendFillsItsRecipient();
        CheckSyncedWaitsForTheWaitingPayments();
        CheckSilentNodeKeepsTheHold();
        CheckSendNowAsksAgain();
        CheckNodeAheadOfItsBlocksEndsTheHold();
        CheckResumedWalletReadsWhatItMissed();
        CheckWalletThatDoesNotOpenAgainIsReported();
        CheckPaymentTheNodeDoesNotKnow();
        CheckSyncedShowsTheWaitingPayments();
        CheckLinkWithoutAmountTakesNone();
        CheckLinkAmountGoesWithItsPayee();
        CheckPinRestartAsksAboutPaymentsAgain();
        CheckNodeSwitchWaitsForARestart();
        CheckRestoreHeightAsksAboutPaymentsAgain();
        CheckLockDuringARestartKeepsSyncProgress();
        CheckScanOutlivesAStartThatDoesNotEnd();
    }

    private static readonly DaemonProbe NodeAtTip = new(1_712_404, 0, Synchronized: true, SynchronizedKnown: true);

    private static WalletViewModel WalletWithPayments(params (string TxId, uint? Account, ulong Amount)[] payments)
    {
        var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
        secrets.AccountLabels[1] = "Savings";
        foreach ((string txId, uint? account, ulong amount) in payments)
        {
            secrets.RecordPayment(txId, new SentPayment
            {
                TxKey = SampleTxId(73), NeedsCheck = true, Account = account,
                Destinations = [new SentDestination { Address = SampleAddress('5', 72), Amount = amount }],
            });
        }

        return Fill(WalletViewModel.ForPreview(secrets));
    }

    /// <summary>Before its coins are found, wallet-rpc reports the change of an own payment as an arrival.</summary>
    private static void CheckWaitingPaymentIsShownAsSent()
    {
        const ulong Paid = 5_000_000_000_000;
        string txid = SampleTxId(71);
        TransferEntry Arrival(ulong amount, uint account = 0) => new()
        {
            TxId = txid, Type = "pool", Amount = amount, Fee = 30_000_000, Timestamp = (ulong)SampleEpoch,
            SubaddrIndex = new SubaddressIndex { Major = account },
        };

        var failed = new List<string>();
        foreach (uint? account in new uint?[] { 0, null })
        {
            WalletViewModel vm = WalletWithPayments((txid, account, Paid));
            vm.SetHistory([Arrival(30_086_690_413_699)]);
            HistoryRow? row = vm.History.SingleOrDefault();
            if (row is not { IsOutgoing: true, IsPending: true, HasDestinations: true, Entry.Amount: Paid } || row.BalanceText.Contains('-'))
            {
                failed.Add($"account {account?.ToString() ?? "unknown"}: '{row?.Title} {row?.AmountText}', balance '{row?.BalanceText}'");
            }
        }

        // Another account of this wallet that is paid by it really receives.
        foreach ((uint? from, uint shown) in new (uint?, uint)[] { (1, 0), (null, 0) })
        {
            WalletViewModel vm = WalletWithPayments((txid, from, Paid));
            vm.SetHistory([Arrival(Paid, shown)]);
            if (vm.History.SingleOrDefault() is not { IsIncoming: true })
            {
                failed.Add($"an arrival from account {from?.ToString() ?? "unknown"} is not shown as one");
            }
        }

        Expect(failed.Count == 0,
            "Waiting payment ok: a recorded payment that waits for its block shows as sent, with its amount and recipient, and an arrival in another account stays one.",
            "Waiting payment: " + string.Join("; ", failed));
    }

    /// <summary>wallet-rpc works out what a payment sent from the coins it knew when it met the payment. It knew one of them after a
    /// first step of the scan that held one coin and not the others, and then gives too little, or, below zero, a number near
    /// 2^64. The record of the vault has the right amount.</summary>
    private static void CheckListedPaymentShowsTheRecordedAmount()
    {
        const ulong Paid = 10_000_000_000_000, Fee = 2_608_800_000, Coin = 500_000_000_000;
        const ulong Wrapped = 18_446_718_995_912_475_860;
        string txid = SampleTxId(71);
        var failed = new List<string>();
        TransferEntry[] Rows(string type, ulong amount) =>
        [
            new() { TxId = SampleTxId(72), Type = "in", Amount = 30 * Coin, Height = 1_000, Timestamp = 1_000 },
            new() { TxId = txid, Type = type, Amount = amount, Fee = Fee, Height = type == "out" ? 1_700_000UL : 0, Timestamp = (ulong)SampleEpoch },
            new() { TxId = SampleTxId(74), Type = "in", Amount = Coin, Height = 1_700_010, Timestamp = (ulong)SampleEpoch + 60 },
        ];

        foreach (string type in new[] { "pending", "out" })
        {
            foreach (ulong given in new[] { Wrapped, Coin, Paid })
            {
                WalletViewModel vm = WalletWithPayments((txid, 0, Paid));
                vm.SetHistory(Rows(type, given));
                HistoryRow row = vm.History.Single(r => r.TxId == txid);
                string balance = type == "out" ? "4.9973912" : "5.4973912"; // one that waits for its block comes last
                string csv = vm.BuildHistoryCsv().Split('\n').Single(l => l.Contains(txid, StringComparison.Ordinal));
                if (row.AmountText != "−10 XMR" || row.BalanceText != balance || !csv.Contains($",{type},10,0.0026088,", StringComparison.Ordinal))
                {
                    failed.Add($"{type} given as {given}: '{row.AmountText}', balance '{row.BalanceText}', CSV '{csv.Trim()}'");
                }
            }
        }

        // What it sent to an address of the paying account never left that account; another account's address did leave it.
        WalletViewModel toSelf = WalletWithPayments((txid, 0, Paid));
        SentPayment record = toSelf.Profile.Profile.Wallets[0].Payments[txid];
        record.Destinations.Add(new SentDestination { Address = toSelf.Addresses[1].Address, Amount = Coin });
        toSelf.SetHistory(Rows("out", Wrapped));
        string partly = toSelf.History.Single(r => r.TxId == txid).AmountText;

        // Without a record nothing says the amount, so none is shown, and no balance after it either.
        WalletViewModel unrecorded = WalletWithPayments();
        unrecorded.SetHistory(Rows("out", Wrapped));
        HistoryRow unknown = unrecorded.History.Single(r => r.TxId == txid);
        string[] balances = unrecorded.History.OrderBy(r => r.Entry.Height).Select(r => r.BalanceText).ToArray();
        bool isSilent = unknown.AmountText == "amount unknown" && unknown.LedgerOutgoingText == "unknown" && balances.SequenceEqual(["15", "", ""])
                        && unrecorded.BuildHistoryCsv().Contains(",out,,0.0026088,", StringComparison.Ordinal);
        Expect(failed.Count == 0 && partly == "−10 XMR" && isSilent,
            "Amount of a payment ok: a payment listed as sent shows what the vault recorded, with the right balance and export, and an impossible amount is not shown.",
            $"Amount of a payment: {string.Join("; ", failed)}; partly to the same account '{partly}'; without a record '{unknown.AmountText}', balances [{string.Join(", ", balances)}]");
    }

    private static void CheckOnePressNeedsAListedPayment()
    {
        string txid = SampleTxId(71);
        WalletViewModel With(string? type)
        {
            WalletViewModel vm = WalletWithPayments((txid, 0, 5));
            vm.WholeHistoryForCheck = _ => type == "unreadable"
                ? Task.FromException<IReadOnlyList<TransferEntry>>(new TimeoutException())
                : Task.FromResult<IReadOnlyList<TransferEntry>>(type is null ? [] : [new TransferEntry { TxId = txid, Type = type, Amount = 9 }]);
            return vm;
        }

        void Press(WalletViewModel vm) => Run(vm.DismissSendResultCommand.ExecuteAsync(null));

        var failed = new List<string>();
        foreach (string listed in new[] { "out", "pending", "pool" })
        {
            WalletViewModel vm = With(listed);
            Press(vm);
            if (vm.SendNeedsCheck || vm.SendResult != "History lists this payment as sent. Do not send it again." || !vm.SendSucceeded || !vm.CanReview)
            {
                failed.Add($"listed as {listed}, one press left '{vm.SendResult}'");
            }
        }

        // wallet-rpc lists what it finds in the node only from the next call on, so each press asks twice, the second press too.
        foreach (int listedFrom in new[] { 2, 3, 4 })
        {
            WalletViewModel vm = With(null);
            int asked = 0;
            vm.WholeHistoryForCheck = _ => Task.FromResult<IReadOnlyList<TransferEntry>>(++asked >= listedFrom ? [new TransferEntry { TxId = txid, Type = "pending", Amount = 9 }] : []);
            Press(vm);
            bool first = vm.SendNeedsCheck == listedFrom > 2;
            if (vm.SendNeedsCheck)
            {
                Press(vm);
            }

            if (!first || vm.SendNeedsCheck || !vm.SendResult.StartsWith("History lists this payment as sent.", StringComparison.Ordinal))
            {
                failed.Add($"listed from question {listedFrom} on: first press right={first}, then '{vm.SendResult}'");
            }
        }

        foreach (string? missing in new[] { null, "failed", "unreadable" })
        {
            WalletViewModel vm = With(missing);
            Press(vm);
            bool kept = vm.SendNeedsCheck && !vm.CanReview && vm.SendResultDetail.EndsWith(WalletViewModel.NotListedText, StringComparison.Ordinal);
            string toast = string.Empty;
            vm.ToastRequested += (text, _) => toast = text;
            Press(vm);
            if (!kept || vm.SendNeedsCheck || toast.Length == 0)
            {
                failed.Add($"{missing ?? "not listed"}: first press kept the warning={kept} ('{vm.SendResultDetail}'), second recorded it={!vm.SendNeedsCheck}");
            }
        }

        // Pressed while scanning, and again once synced: what the first press said was about the scan alone.
        WalletViewModel scanning = With(null);
        scanning.IsSynced = false;
        Press(scanning);
        scanning.IsSynced = true;
        Press(scanning);
        if (!scanning.SendNeedsCheck || scanning.SendResultDetail.Contains(WalletViewModel.StillScanningText, StringComparison.Ordinal)
            || !scanning.SendResultDetail.EndsWith(WalletViewModel.NotListedText, StringComparison.Ordinal))
        {
            failed.Add($"synced after the first press: '{scanning.SendResultDetail}'");
        }

        Expect(failed.Count == 0,
            "I checked it ok: one press is enough only when History lists the payment as sent; otherwise it says so and asks for a second one.",
            "I checked it: " + string.Join("; ", failed));
    }

    private static void CheckPaymentToCheckNamesItsAccount()
    {
        string first = SampleTxId(71), second = SampleTxId(74), third = SampleTxId(75);
        string one = WalletWithPayments((first, 1, 5)).SendResult;
        string primary = WalletWithPayments((first, 0, 5)).SendResult;
        string several = WalletWithPayments((first, 1, 5), (second, 2, 5), (third, null, 5)).SendResult;

        // A payment confirmed from the second account, whose broadcast fails, records that account and names it.
        WalletViewModel vm = WalletWithPayments();
        WalletCredentials secrets = vm.Profile.Profile.Wallets[0];
        vm.Accounts.Add(new AccountChoice(1, "Savings"));
        vm.SelectedAccount = vm.Accounts[1];
        vm.PreparedForCheck(new TransferResult { TxHash = first, TxKey = SampleTxId(73), Amount = 5, Fee = 1, TxMetadata = "00" },
            [new SentDestination { Address = SampleAddress('5', 72), Amount = 5 }]);
        vm.SelectedAccount = vm.Accounts[0];
        Run(vm.ConfirmSendCommand.ExecuteAsync(null));
        bool recorded = secrets.Payments[first].Account == 1 && vm.SendResult.Contains("in History of account “Savings” before", StringComparison.Ordinal);

        Expect(one.Contains($"txid {first} in History of account “Savings” before", StringComparison.Ordinal)
               && primary.Contains($"txid {first} in History before", StringComparison.Ordinal)
               && several.Contains($"txids {first} (account “Savings”), {second} (account #2), {third} in History before", StringComparison.Ordinal) && recorded,
            "Account of a payment to check ok: the warning names the account whose History lists the payment.",
            $"Account of a payment to check: '{one}' / '{primary}' / '{several}' / sent from the second account={recorded} ('{vm.SendResult}')");
    }

    /// <summary>The account is noted at the press of Review or Send max. The picker can move on before Send now, and the record must
    /// still name the account that paid.</summary>
    private static void CheckReviewRecordsThePayingAccount()
    {
        var failed = new List<string>();
        foreach (bool everything in new[] { false, true })
        {
            string txid = SampleTxId(everything ? 71 : 74);
            uint? asked = null;
            using var backend = new WalletRpcStandIn((method, given) =>
            {
                asked = method is "transfer" or "sweep_all" ? given.GetProperty("account_index").GetUInt32() : asked;
                return method switch
                {
                    "validate_address" => new { valid = true },
                    "transfer" => new { tx_hash = txid, tx_key = SampleTxId(73), amount = 1_000_000_000_000UL, fee = 1UL, tx_metadata = "00" },
                    "sweep_all" => new { tx_hash_list = new[] { txid }, tx_key_list = new[] { SampleTxId(73) }, amount_list = new[] { 5UL }, fee_list = new[] { 1UL }, tx_metadata_list = new[] { "00" } },
                    "relay_tx" => new { tx_hash = txid },
                    _ => new { },
                };
            });
            WalletViewModel vm = WalletWithPayments();
            WalletCredentials secrets = vm.Profile.Profile.Wallets[0];
            vm.SaveForCheck = () => Task.FromResult<string?>(null);
            vm.NowForCheck = () => DateTimeOffset.FromUnixTimeSeconds(SampleEpoch);
            var service = new MoneroWalletService("unused");
            service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
            vm.UseBackendForCheck(service);
            vm.RefreshForCheck = () => Task.CompletedTask;
            vm.Accounts.Add(new AccountChoice(1, "Savings"));
            vm.SelectedAccount = vm.Accounts[1];
            vm.UnlockedBalance = 3m;
            vm.SendAddress = InfoStagenetAddress;
            vm.SendAmountText = everything ? string.Empty : "1";
            Run((everything ? vm.ReviewSendMaxCommand : vm.ReviewSendCommand).ExecuteAsync(null));
            bool shown = vm.ShowSendConfirm;
            vm.SelectedAccount = vm.Accounts[0];
            vm.ConfirmHeld = false;
            Run(vm.ConfirmSendCommand.ExecuteAsync(null));
            SentPayment? kept = secrets.Payments.GetValueOrDefault(txid);
            Run(service.DisposeAsync().AsTask());
            if (!shown || asked != 1 || kept is not { Account: 1, NeedsCheck: false, Time: SampleEpoch } || !vm.SendSucceeded)
            {
                failed.Add($"{(everything ? "Send max" : "Review")}: shown={shown}, paid from {asked}, recorded under {kept?.Account} at {kept?.Time}, '{vm.SendResult}'");
            }
        }

        Expect(failed.Count == 0,
            "Paying account ok: Review and Send max record the account they pay from, and the time.",
            "Paying account: " + string.Join("; ", failed));
    }

    private static void CheckFailedSendMaxNamesWhatMayHaveLeft()
    {
        string[] ids = [SampleTxId(71), SampleTxId(74)];
        WalletViewModel vm = WalletWithPayments();
        vm.PreparedForCheck(new SweepAllResult { TxHashList = [.. ids], TxKeyList = [SampleTxId(73), SampleTxId(76)], AmountList = [5, 6], FeeList = [1, 1], TxMetadataList = ["00", "00"] },
            SampleAddress('5', 72));
        Run(vm.ConfirmSendCommand.ExecuteAsync(null)); // with no backend the broadcast fails
        List<string> recorded = [.. vm.Profile.Profile.Wallets[0].Payments.Keys];
        Expect(vm.SendNeedsCheck && vm.SendResult.Contains(ids[0], StringComparison.Ordinal) && !vm.SendResult.Contains(ids[1], StringComparison.Ordinal)
               && vm.SendResult.Contains(" The rest was not sent.", StringComparison.Ordinal) && recorded.SequenceEqual([ids[0]]),
            "Failed Send max ok: the message names the transaction that may have left, and the record keeps only that one.",
            $"Failed Send max: '{vm.SendResult}', recorded {recorded.Count}");
    }

    /// <summary>A Send max of three transactions is cut off at the second one: by an error, by a lock, by a sleep, and by a sleep that
    /// comes while a lock waits for it. The vault then
    /// holds the first as sent and the second as one to check. The third never went to monero-wallet-rpc, so it is not in the vault,
    /// and the older payment that made room for it is back.</summary>
    private static void CheckCutOffSendMaxKeepsOnlyWhatMayHaveLeft()
    {
        var failed = new List<string>();
        string[] ids = [SampleTxId(71), SampleTxId(74), SampleTxId(75)];
        foreach (string end in new[] { "error", "lock", "sleep", "sleep during a lock" })
        {
            bool sleeps = end.StartsWith("sleep", StringComparison.Ordinal);
            string path = Path.Combine(Path.GetTempPath(), "xrt-send-max-check-" + Guid.NewGuid().ToString("N") + ".dat");
            using var asked = new ManualResetEventSlim();
            using var over = new ManualResetEventSlim();
            int relayed = 0;
            using var backend = new WalletRpcStandIn(method =>
            {
                if (method != "relay_tx")
                {
                    return new { };
                }

                int part = Interlocked.Increment(ref relayed);
                if (part == 1)
                {
                    return new { tx_hash = ids[0] };
                }

                asked.Set();
                if (end != "error")
                {
                    over.Wait(TimeSpan.FromSeconds(60)); // no answer before the check is over
                }

                return new RpcFailure(-4, "no connection to daemon");
            });
            try
            {
                var wallet = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet, Mnemonic = "abandon", RestoreHeight = 1, DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "secret" };
                for (int i = 0; i < WalletCredentials.MaxPayments; i++)
                {
                    wallet.RecordPayment(SampleTxId(5000 + i), new SentPayment { TxKey = SampleTxId(73) });
                }

                using (PinnedSecret pw = PinnedSecret.FromPassword("test-password-123".ToCharArray()))
                {
                    VaultStore.Create(path, pw, wallet, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
                }

                using PinnedSecret open = PinnedSecret.FromPassword("test-password-123".ToCharArray());
                using OpenVault session = VaultStore.Load(path).OpenSession(open)!;
                var profile = new ProfileViewModel(session);
                WalletViewModel vm = WalletViewModel.ForPreview(profile, profile.Profile.Wallets[0]);
                profile.OpenForPreview(vm);
                var service = new MoneroWalletService("unused");
                service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
                vm.UseBackendForCheck(service);
                vm.PreparedForCheck(new SweepAllResult
                {
                    TxHashList = [.. ids], TxKeyList = [SampleTxId(73), SampleTxId(76), SampleTxId(77)], AmountList = [5, 6, 7], FeeList = [1, 1, 1], TxMetadataList = ["00", "01", "02"],
                }, SampleAddress('5', 72));
                Task send = vm.ConfirmSendCommand.ExecuteAsync(null);
                bool reached = PumpUntil(() => asked.IsSet, 30);
                Task? locking = null;
                if (end == "lock")
                {
                    profile.BroadcastWaitForCheck = TimeSpan.FromMilliseconds(300);
                    Run(profile.LockAsync());
                }
                else if (end == "sleep during a lock")
                {
                    locking = profile.LockAsync();
                    Pump(300);
                }

                if (sleeps)
                {
                    profile.StopForSleep();
                }
                else
                {
                    Run(send);
                }

                // After a sleep nothing else runs before the computer stops, so the vault is read before anything does. On a busy
                // computer the write the sleep asked for can end a little later.
                Dictionary<string, SentPayment> kept;
                var waited = System.Diagnostics.Stopwatch.StartNew();
                while (true)
                {
                    using PinnedSecret again = PinnedSecret.FromPassword("test-password-123".ToCharArray());
                    using OpenVault reread = VaultStore.Load(path).OpenSession(again)!;
                    kept = reread.Profile.Wallets[0].Payments;
                    if (!kept.ContainsKey(ids[2]) || waited.Elapsed > TimeSpan.FromSeconds(10))
                    {
                        break;
                    }

                    Thread.Sleep(200);
                }

                Run(send);
                over.Set();
                // The first is still marked after a sleep that came before its mark was cleared: the save at the end clears all at once.
                bool first = kept.GetValueOrDefault(ids[0]) is { } one && one.NeedsCheck == sleeps;
                bool second = kept.GetValueOrDefault(ids[1]) is { NeedsCheck: true };
                bool third = !kept.ContainsKey(ids[2]);
                bool room = kept.Count == WalletCredentials.MaxPayments && !kept.ContainsKey(SampleTxId(5001)) && kept.ContainsKey(SampleTxId(5002));
                bool said = sleeps || (vm.SendNeedsCheck && vm.SendResult.Contains("1 of 3 transactions went out", StringComparison.Ordinal)
                                               && vm.SendResult.Contains(" The rest was not sent. Look for txid " + ids[1], StringComparison.Ordinal)
                                               && !vm.SendResult.Contains(ids[0], StringComparison.Ordinal) && !vm.SendResult.Contains(ids[2], StringComparison.Ordinal));
                if (!reached || !first || !second || !third || !room || !said || relayed != 2)
                {
                    failed.Add($"{end}: broadcasts={relayed}, first settled={first}, second to check={second}, third gone={third}, older payments whole={room} ({kept.Count}), '{vm.SendResult}'");
                }

                Run(locking ?? profile.LockAsync());
            }
            finally
            {
                over.Set();
                File.Delete(path);
            }
        }

        Expect(failed.Count == 0,
            "Send max cut off ok: after an error, a lock and a sleep, the vault holds what went out and what may have, and nothing that was never handed over.",
            "Send max cut off: " + string.Join("; ", failed));
    }

    /// <summary>A lock that comes while the vault still records a Send max: nothing is handed to monero-wallet-rpc after it, and
    /// nothing stays recorded.</summary>
    private static void CheckLockBeforeTheFirstBroadcastSendsNothing()
    {
        int relayed = 0;
        using var backend = new WalletRpcStandIn(method =>
        {
            relayed += method == "relay_tx" ? 1 : 0;
            return new { tx_hash = SampleTxId(71) };
        });
        WalletViewModel vm = WalletWithPayments();
        WalletCredentials secrets = vm.Profile.Profile.Wallets[0];
        var service = new MoneroWalletService("unused");
        service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
        vm.UseBackendForCheck(service);
        var saving = new TaskCompletionSource<string?>();
        vm.SaveForCheck = () => saving.Task;
        vm.PreparedForCheck(new SweepAllResult { TxHashList = [SampleTxId(71), SampleTxId(74)], TxKeyList = [SampleTxId(73), SampleTxId(76)], AmountList = [5, 6], FeeList = [1, 1], TxMetadataList = ["00", "01"] },
            SampleAddress('5', 72));
        Task send = vm.ConfirmSendCommand.ExecuteAsync(null);
        bool recordedFirst = secrets.Payments.Count == 2 && !send.IsCompleted;
        Task ending = vm.DisposeAsync().AsTask();
        saving.SetResult(null);
        Run(send);
        Run(ending);
        Expect(recordedFirst && relayed == 0 && secrets.Payments.Count == 0 && !vm.SendNeedsCheck && !vm.Relaying,
            "Lock before the first broadcast ok: nothing of a Send max is sent after it, and nothing stays recorded.",
            $"Lock before the first broadcast: recorded first={recordedFirst}, broadcasts={relayed}, still recorded={secrets.Payments.Count}, '{vm.SendResult}'");
    }

    /// <summary>The key field of the payment proof never holds the key of another transaction than the one asked about, whether the
    /// lookup fails, cannot start, or is still under way when the next one starts.</summary>
    private static void CheckProofKeyBelongsToItsTransaction()
    {
        string known = SampleTxId(71), unknown = SampleTxId(74), key = SampleTxId(73);
        using var asked = new ManualResetEventSlim();
        using var answer = new ManualResetEventSlim();
        bool late = false, finds = false;
        using var backend = new WalletRpcStandIn(method =>
        {
            if (method == "get_tx_key" && late)
            {
                asked.Set();
                answer.Wait(TimeSpan.FromSeconds(60));
            }

            return finds ? new { tx_key = SampleTxId(76) } : new RpcFailure(-8, "No tx secret key is stored for this tx");
        });
        WalletViewModel vm = WalletWithPayments((known, 0, 5));
        var service = new MoneroWalletService("unused");
        service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
        vm.UseBackendForCheck(service);
        vm.IsReady = true;
        vm.SetHistory([new TransferEntry { TxId = known, Type = "out", Amount = 5, Height = 1_712_390, Timestamp = (ulong)SampleEpoch },
            new TransferEntry { TxId = unknown, Type = "out", Amount = 6, Height = 1_712_391, Timestamp = (ulong)SampleEpoch }]);
        HistoryRow Row(string id) => vm.History.First(r => r.TxId == id);
        var failed = new List<string>();
        void Expected(string how, string expected, string says)
        {
            if (vm.VerifyTxKey != expected || !vm.VerifyResult.StartsWith(says, StringComparison.Ordinal) || (says.Length == 0 && vm.VerifyResult.Length > 0))
            {
                failed.Add($"{how}: key '{vm.VerifyTxKey}', '{vm.VerifyResult}'");
            }
        }

        const string NotFound = "No key could be found", NotReady = "The wallet is not ready yet.";
        Run(vm.ProveRowCommand.ExecuteAsync(Row(known)));
        Expected("Prove with a recorded key", key, string.Empty);
        Run(vm.ProveRowCommand.ExecuteAsync(Row(unknown)));
        Expected("Prove without a key", string.Empty, NotFound);
        vm.VerifyTxKey = key;
        Run(vm.FetchTxKeyCommand.ExecuteAsync(null));
        Expected("Fetch without a key", string.Empty, NotFound);
        vm.IsReady = false;
        vm.VerifyTxKey = key;
        Run(vm.FetchTxKeyCommand.ExecuteAsync(null));
        Expected("Fetch before the wallet is ready", string.Empty, NotReady);

        // An answer, or a failure, that comes after the next question is dropped.
        foreach (bool found in new[] { true, false })
        {
            (vm.IsReady, late, finds) = (true, true, found);
            asked.Reset();
            answer.Reset();
            Task earlier = vm.ProveRowCommand.ExecuteAsync(Row(unknown));
            bool under = PumpUntil(() => asked.IsSet, 30);
            vm.VerifyTxId = SampleTxId(75);
            vm.IsReady = false;
            Run(vm.FetchTxKeyCommand.ExecuteAsync(null));
            answer.Set();
            Run(earlier);
            Expected(found ? "a late key" : "a late failure", string.Empty, NotReady);
            if (!under)
            {
                failed.Add("the backend was not asked");
            }
        }

        Run(service.DisposeAsync().AsTask());
        Expect(failed.Count == 0,
            "Proof key ok: a lookup empties the field first, and an answer to an earlier question changes nothing.",
            "Proof key: " + string.Join("; ", failed));
    }

    /// <summary>Use the most recent send fills the recipient with the ID and the key when the payment had one, and empties the field
    /// otherwise, so that the address of an earlier proof never stays.</summary>
    private static void CheckLastSendFillsItsRecipient()
    {
        string one = SampleTxId(71), several = SampleTxId(74), payee = SampleAddress('5', 72), earlier = SampleAddress('5', 53);
        WalletViewModel vm = WalletWithPayments((one, 0, 5));
        vm.Profile.Profile.Wallets[0].RecordPayment(several, new SentPayment
        {
            TxKey = SampleTxId(76),
            Destinations = [new SentDestination { Address = payee, Amount = 5 }, new SentDestination { Address = earlier, Amount = 6 }],
        });
        string After(string txId)
        {
            (vm.LastTxId, vm.LastTxKey, vm.VerifyAddress) = (txId, SampleTxId(73), earlier);
            vm.PrefillVerifyFromLastCommand.Execute(null);
            return vm.VerifyTxId == txId && vm.VerifyTxKey == SampleTxId(73) ? vm.VerifyAddress : "(ID or key not filled)";
        }

        (string single, string many, string unrecorded) = (After(one), After(several), After(SampleTxId(75)));
        Expect(single == payee && many.Length == 0 && unrecorded.Length == 0,
            "Most recent send ok: its one recipient is filled in, and an earlier address goes when there are several.",
            $"Most recent send: one recipient='{single}', several='{many}', not recorded='{unrecorded}'");
    }

    private static void CheckSyncedWaitsForTheWaitingPayments()
    {
        WalletViewModel vm = Wallet();
        vm.Height = NodeAtTip.Height;
        vm.PoolReadDueForCheck = true;
        vm.ApplyDaemonProbe(NodeAtTip);
        bool waits = !vm.IsSynced && vm.SyncText == WalletViewModel.ReadingPoolText;
        vm.SendAddress = SampleAddress('5', 72);
        vm.SendAmountText = "0.1";
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool held = SaysToWait(vm);
        vm.SendResult = string.Empty;
        Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
        held &= SaysToWait(vm);
        vm.PoolReadDueForCheck = false;
        vm.ApplyDaemonProbe(NodeAtTip);
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool goesOn = !SaysToWait(vm);
        Expect(waits && held && goesOn && vm.IsSynced,
            "Synced ok: it does not show, and no payment is prepared, before the payments that wait in the node were read with every coin known.",
            $"Synced: waits={waits}, Review and Send max held={held}, Review goes on after={goesOn}, synced after={vm.IsSynced} ('{vm.SyncText}')");
    }

    /// <summary>Returns whether the Send tab says that a payment waits for the scan, and how far that is, in the words of the
    /// sync line.</summary>
    private static bool SaysToWait(WalletViewModel vm) =>
        vm.SendResult.EndsWith($"{WalletViewModel.WaitForScanText} {vm.SyncText}", StringComparison.Ordinal);

    /// <summary>Until the scan is done and the waiting payments were read, the balance counts coins that were spent, whether the
    /// wallet is far behind, at the tip, or on a node that does not answer and says nothing about either. Review and Send max
    /// wait all that time.</summary>
    private static void CheckSilentNodeKeepsTheHold()
    {
        static (bool Review, bool Max) Held(WalletViewModel vm)
        {
            vm.SendAddress = SampleAddress('5', 72);
            vm.SendAmountText = "0.1";
            vm.SendResult = string.Empty;
            Run(vm.ReviewSendCommand.ExecuteAsync(null));
            bool review = SaysToWait(vm);
            vm.SendResult = string.Empty;
            Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
            return (review, SaysToWait(vm));
        }

        WalletViewModel vm = Wallet();
        vm.PoolReadDueForCheck = true;
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) noHeightYet = Held(vm);
        vm.Height = NodeAtTip.Height - 500;
        vm.ApplyDaemonProbe(NodeAtTip);
        (bool Review, bool Max) behind = Held(vm);
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) behindSilent = Held(vm);
        vm.Height = NodeAtTip.Height; // the scan ends while the node is silent, or before its next answer is read
        (bool Review, bool Max) atTipBeforeTheNextCheck = Held(vm);
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) atTipSilent = Held(vm);
        vm.PoolReadDueForCheck = false;
        (bool Review, bool Max) read = Held(vm);
        Expect(noHeightYet == (true, true) && behind == (true, true) && behindSilent == (true, true) && atTipBeforeTheNextCheck == (true, true)
               && atTipSilent == (true, true) && read == (false, false),
            "Payment during a scan ok: none is prepared before the scan is done and the waiting payments were read, on a silent node too.",
            $"Payment during a scan (Review, Send max held): no height yet={noHeightYet}, behind={behind}, behind and silent={behindSilent}, at tip before a check={atTipBeforeTheNextCheck}, at tip silent={atTipSilent}, after the read={read}");
    }

    /// <summary>Send now asks once more what Review asked. A payment whose wallet has a scan to finish, or whose backend was
    /// replaced, is taken away unsent, and nothing is recorded for it.</summary>
    private static void CheckSendNowAsksAgain()
    {
        var failed = new List<string>();
        foreach (bool everything in new[] { false, true })
        {
            foreach (string change in new[] { "scan", "backend", "retry" })
            {
                string txid = SampleTxId(71);
                WalletViewModel vm = WalletWithPayments();
                WalletCredentials secrets = vm.Profile.Profile.Wallets[0];
                if (everything)
                {
                    vm.PreparedForCheck(new SweepAllResult { TxHashList = [txid], TxKeyList = [SampleTxId(73)], AmountList = [5], FeeList = [1], TxMetadataList = ["00"] }, SampleAddress('5', 72));
                }
                else
                {
                    vm.PreparedForCheck(new TransferResult { TxHash = txid, TxKey = SampleTxId(73), Amount = 5, Fee = 1, TxMetadata = "00" }, [new SentDestination { Address = SampleAddress('5', 72), Amount = 5 }]);
                }

                switch (change)
                {
                    case "scan": vm.PoolReadDueForCheck = true; break;
                    case "backend": vm.UseBackendForCheck(new MoneroWalletService("unused")); break;
                    default: Run(vm.StartForCheck()); break; // Retry after the backend stopped; it fails here, for want of a program
                }

                bool dropped = change == "retry" && !vm.ShowSendConfirm;
                Run(vm.ConfirmSendCommand.ExecuteAsync(null));
                if (vm.ShowSendConfirm || vm.SendNeedsCheck || secrets.Payments.Count > 0 || dropped != (change == "retry")
                    || !vm.SendResult.StartsWith("Nothing was sent", StringComparison.Ordinal) || (change == "scan" && !SaysToWait(vm)))
                {
                    failed.Add($"{(everything ? "Send max" : "a payment")}, {change}: open={vm.ShowSendConfirm}, recorded={secrets.Payments.Count}, '{vm.SendResult}'");
                }
            }
        }

        Expect(failed.Count == 0,
            "Send now ok: it sends nothing while the scan has something to finish, or once another backend runs than the one that built the payment.",
            "Send now: " + string.Join("; ", failed));
    }

    /// <summary>One address can stand for several nodes, one of them a few blocks behind the other. The wallet then never reaches
    /// the height it is told, and payments must not wait for that. The backend itself has to say that there are no more
    /// blocks; while it cannot, or the gap is wide enough to hide a coin that a waiting payment spends, they wait.</summary>
    private static void CheckNodeAheadOfItsBlocksEndsTheHold()
    {
        (bool Held, int Reopened) After(ulong ahead, bool nodeAnswersBackend = true, bool blocksArrive = false)
        {
            int reopened = 0, refreshed = 0;
            using var backend = new WalletRpcStandIn(method =>
            {
                reopened += method == "open_wallet" ? 1 : 0;
                refreshed += method == "refresh" ? 1 : 0;
                return method switch
                {
                    "refresh" when !nodeAnswersBackend => new RpcFailure(-38, "no connection to daemon"),
                    "get_height" => new { height = NodeAtTip.Height + (blocksArrive ? (ulong)Math.Min(refreshed, 1) : 0) },
                    _ => new { },
                };
            });
            WalletViewModel vm = WalletWithPayments();
            var service = new MoneroWalletService("unused");
            service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint), new CharSecret("file password"));
            vm.UseBackendForCheck(service);
            vm.ProbeNodeForCheck = (_, _) => Task.FromResult(NodeAtTip with { Height = NodeAtTip.Height + ahead });
            vm.RequestRefreshSoon();
            Run(vm.RefreshTickAsync());
            vm.SendAddress = SampleAddress('5', 72);
            vm.SendAmountText = "0.1";
            Run(vm.ReviewSendCommand.ExecuteAsync(null));
            bool held = SaysToWait(vm);
            Run(service.DisposeAsync().AsTask());
            return (held, reopened);
        }

        var few = After(3);
        var most = After(WalletViewModel.BlocksWithoutCoins - 1);
        var many = After(WalletViewModel.BlocksWithoutCoins);
        var silent = After(3, nodeAnswersBackend: false);
        var arriving = After(3, blocksArrive: true);
        Expect(few == (false, 1) && most == (false, 1) && many == (true, 0) && silent == (true, 0) && arriving == (true, 0),
            "Node ahead of its blocks ok: once the backend has every block the node hands out, the waiting payments are read and payments go on.",
            $"Node ahead of its blocks (held, opened again): 3 ahead={few}, 9 ahead={most}, 10 ahead={many}, 3 ahead and silent={silent}, blocks still arriving={arriving}");
    }

    /// <summary>A wallet that resumed from kept files reads the waiting transactions again only when something says that it
    /// missed one: a recorded payment nobody lists, or a waiting arrival. A secure wallet has no records and always does.</summary>
    private static void CheckResumedWalletReadsWhatItMissed()
    {
        string txid = SampleTxId(71);
        int Reopened(string? listedAs, bool isRecorded, bool isSecure = false)
        {
            int reopened = 0;
            using var backend = new WalletRpcStandIn(method =>
            {
                reopened += method == "open_wallet" ? 1 : 0;
                var row = new[] { new { txid, type = reopened > 0 ? "pending" : listedAs, amount = 7_000_000_000_000UL, timestamp = SampleEpoch } };
                return method switch
                {
                    "get_height" => new { height = NodeAtTip.Height },
                    "get_transfers" when reopened > 0 || listedAs == "pending" => new { pending = row },
                    "get_transfers" when listedAs == "pool" => new { pool = row },
                    _ => new { },
                };
            });
            WalletViewModel vm = isSecure
                ? Fill(OpenSecureForPreview(SecureDemoProfile(), null))
                : isRecorded ? WalletWithPayments((txid, 0, 7_000_000_000_000)) : WalletWithPayments();
            var service = new MoneroWalletService("unused");
            service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint), new CharSecret("file password"), isResumed: true);
            vm.UseBackendForCheck(service);
            vm.ProbeNodeForCheck = (_, _) => Task.FromResult(NodeAtTip);
            vm.RequestRefreshSoon();
            Run(vm.RefreshTickAsync());
            if (service.PoolReadDue || !vm.IsSynced)
            {
                reopened = -1; // it has to end either way
            }

            Run(service.DisposeAsync().AsTask());
            return reopened;
        }

        int nothing = Reopened(null, isRecorded: false), known = Reopened("pending", isRecorded: true);
        int missed = Reopened(null, isRecorded: true), arrival = Reopened("pool", isRecorded: false), secure = Reopened(null, isRecorded: false, isSecure: true);
        Expect(nothing == 0 && known == 0 && missed == 1 && arrival == 1 && secure == 1,
            "Resumed wallet ok: it reads the waiting transactions again when a recorded payment is missing or one arrives, a secure wallet always.",
            $"Resumed wallet, times opened again: nothing waits={nothing}, a listed payment={known}, a missing one={missed}, an arrival={arrival}, a secure wallet={secure}");
    }

    private static void CheckWalletThatDoesNotOpenAgainIsReported()
    {
        using var backend = new WalletRpcStandIn(method => method switch
        {
            "get_height" => new { height = NodeAtTip.Height },
            "open_wallet" => new RpcFailure(-1, "Failed to open wallet"),
            _ => new { },
        });
        WalletViewModel vm = WalletWithPayments();
        var service = new MoneroWalletService("unused");
        service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint), new CharSecret("file password"));
        vm.UseBackendForCheck(service);
        vm.ProbeNodeForCheck = (_, _) => Task.FromResult(NodeAtTip);
        vm.RequestRefreshSoon();
        Run(vm.RefreshTickAsync());
        Run(service.DisposeAsync().AsTask());
        Expect(vm.StartupFailed && !vm.IsReady && !vm.IsSynced && vm.CanRefresh && vm.Status.Contains("closed the wallet and did not open it again. Press Retry", StringComparison.Ordinal),
            "Wallet not opened again ok: the screen says so and offers Retry.",
            $"Wallet not opened again: failed={vm.StartupFailed}, ready={vm.IsReady}, synced={vm.IsSynced}, '{vm.Status}'");
    }

    /// <summary>A payment the vault recorded and no account lists was dropped by the node, or never reached it, or is hidden by
    /// it. Its coins count as unspent, so without a word the user pays again.</summary>
    private static void CheckPaymentTheNodeDoesNotKnow()
    {
        const ulong Paid = 5_000_000_000_000;
        string txid = SampleTxId(71);
        long now = SampleEpoch;
        var failed = new List<string>();

        // Refreshes a wallet with one recorded payment against a backend that lists what `history` gives (by account, or null for all).
        (WalletViewModel Vm, Action Refresh) Open(Func<uint?, object> history, Action<WalletCredentials, SentPayment> change, bool synced = true)
        {
            var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet, RestoreHeight = 1_000 };
            var paid = new SentPayment
            {
                TxKey = SampleTxId(73), Account = 0, Time = now - 3_600,
                Destinations = [new SentDestination { Address = SampleAddress('5', 72), Amount = Paid }],
            };
            change(secrets, paid);
            secrets.RecordPayment(txid, paid);
            WalletViewModel vm = Fill(WalletViewModel.ForPreview(secrets));
            vm.NowForCheck = () => DateTimeOffset.FromUnixTimeSeconds(now);
            var backend = new WalletRpcStandIn((method, asked) => method switch
            {
                "get_height" => new { height = NodeAtTip.Height },
                "get_accounts" => new { subaddress_accounts = new[] { new { account_index = 0, balance = 0 }, new { account_index = 1, balance = 0 } } },
                "get_transfers" => history(asked.TryGetProperty("account_index", out JsonElement account) ? account.GetUInt32() : null),
                _ => new { },
            });
            var service = new MoneroWalletService("unused");
            service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
            vm.UseBackendForCheck(service);
            vm.ProbeNodeForCheck = (_, _) => Task.FromResult(NodeAtTip with { Synchronized = synced });
            return (vm, () =>
            {
                vm.RequestRefreshSoon();
                Run(vm.RefreshTickAsync());
            });
        }

        static object Nothing(uint? account) => new { };
        object Listed(string type) => type == "out"
            ? new { @out = new[] { new { txid, type, amount = Paid, height = 1_712_000, timestamp = now } } }
            : new { pending = new[] { new { txid, type, amount = Paid, height = 0, timestamp = now } } };

        (WalletViewModel missing, Action refresh) = Open(Nothing, (_, _) => { });
        refresh();
        HistoryRow? row = missing.History.SingleOrDefault();
        if (row is not { IsUnseen: true, IsPending: false, HasDestinations: true, Entry.Amount: Paid } || row.TxId != txid || row.Title != "Not seen"
            || !row.Detail.Contains("not seen at this node", StringComparison.Ordinal)
            || !missing.UnseenNotice.Contains(txid, StringComparison.Ordinal) || !missing.UnseenNotice.Contains("5 XMR", StringComparison.Ordinal))
        {
            failed.Add($"no word about it: rows '{row?.Title} {row?.AmountText} {row?.Detail}', notice '{missing.UnseenNotice}'");
        }

        missing.Height++;
        if (row is not null && !missing.History.Contains(row))
        {
            failed.Add("a new block builds the list again, which loses the place it was scrolled to");
        }

        missing.HideBalances = true;
        bool masked = !missing.UnseenNotice.Contains("5 XMR", StringComparison.Ordinal) && missing.UnseenNotice.Contains(txid, StringComparison.Ordinal);
        missing.HideBalances = false;
        missing.CloseUnseenNoticeCommand.Execute(null);
        refresh();
        if (!masked || missing.UnseenNotice.Length > 0 || missing.History.Count != 1)
        {
            failed.Add($"the notice: hidden with the balances={masked}, after it was closed '{missing.UnseenNotice}', rows {missing.History.Count}");
        }

        // wallet-rpc calls a payment failed that its node has not had for some minutes, and counts its coins as unspent. It may
        // still arrive, so it reads like one that is not listed, also where there is no record of it.
        object Dropped(uint? account) => account is null or 0
            ? new { failed = new[] { new { txid, type = "failed", amount = Paid, fee = 30_000_000, height = 0, timestamp = now - 3_600 } } }
            : new { };
        foreach (bool recorded in new[] { true, false })
        {
            (WalletViewModel dropped, Action refreshDropped) = Open(Dropped, (_, p) => p.Time = recorded ? p.Time : null);
            refreshDropped();
            refreshDropped();
            if (dropped.History.SingleOrDefault() is not { IsUnseen: true, IsPending: false, IsOutgoing: true, Title: "Not seen" } shown
                || !shown.ConfirmationsText.Contains("may still arrive", StringComparison.Ordinal) || !shown.StatusTip.Contains("may still arrive", StringComparison.Ordinal)
                || dropped.UnseenNotice.Contains(txid, StringComparison.Ordinal) != recorded
                || shown.FeeLine != "0.00003 XMR" || !dropped.BuildHistoryCsv().Contains($",unseen,5,0.00003,0,{txid}", StringComparison.Ordinal))
            {
                failed.Add($"one that wallet-rpc calls failed, recorded={recorded}: CSV '{dropped.BuildHistoryCsv()}', rows {string.Join(", ", dropped.History.Select(r => $"{r.Title}: {r.ConfirmationsText}"))}, notice '{dropped.UnseenNotice}'");
            }
        }

        // The node learns of it: the row becomes the payment, and the notice goes.
        bool arrived = false;
        (WalletViewModel late, Action refreshLate) = Open(_ => arrived ? Listed("pending") : new { }, (_, _) => { });
        refreshLate();
        bool said = late.UnseenNotice.Length > 0;
        arrived = true;
        refreshLate();
        refreshLate();
        if (!said || late.UnseenNotice.Length > 0 || late.History.SingleOrDefault() is not { IsPending: true, IsUnseen: false })
        {
            failed.Add($"once the node knows it: said before={said}, notice '{late.UnseenNotice}', rows {string.Join(", ", late.History.Select(r => r.Title))}");
        }

        foreach ((string what, Func<uint?, object> history, Action<WalletCredentials, SentPayment> change, bool synced) in new (string, Func<uint?, object>, Action<WalletCredentials, SentPayment>, bool)[]
                 {
                     ("a record without a time", Nothing, (_, p) => p.Time = null, true),
                     ("a wallet that has not caught up", Nothing, (_, _) => { }, false),
                     ("a payment another account lists", a => a == 0 ? new { } : Listed("out"), (_, p) => p.Account = 1, true),
                     ("a watch-only wallet", Nothing, (w, _) => w.Kind = WalletKind.ViewOnly, true),
                     ("a payment from before a raised restore height", Nothing, (w, p) =>
                     {
                         p.Time = now - (30 * 86_400);
                         w.MoveRestoreHeight(NodeAtTip.Height - 5_000);
                     }, true),
                 })
        {
            (WalletViewModel quiet, Action refreshQuiet) = Open(history, change, synced);
            refreshQuiet();
            if (quiet.UnseenNotice.Length > 0 || quiet.History.Any(r => r.IsUnseen))
            {
                failed.Add($"{what} is reported: '{quiet.UnseenNotice}'");
            }
        }

        // An old one keeps its row and says nothing on the Send tab; one after a raised height is reported.
        (WalletViewModel old, Action refreshOld) = Open(Nothing, (_, p) => p.Time = now - (30 * 86_400));
        refreshOld();
        (WalletViewModel raised, Action refreshRaised) = Open(Nothing, (w, _) => w.MoveRestoreHeight(NodeAtTip.Height - 5_000));
        refreshRaised();
        if (old.UnseenNotice.Length > 0 || !old.History.Any(r => r.IsUnseen) || raised.UnseenNotice.Length == 0)
        {
            failed.Add($"a month old: notice '{old.UnseenNotice}', row={old.History.Any(r => r.IsUnseen)}; after a raised height: '{raised.UnseenNotice}'");
        }

        Expect(failed.Count == 0,
            "Payment the node does not know ok: it has a row with its transaction ID and a notice that can be closed, and nothing is said about one that may lie outside the scan.",
            "Payment the node does not know: " + string.Join("; ", failed));
    }

    /// <summary>Runs refreshes against a stand-in for wallet-rpc that, like the real one after a scan, counts the coins of a
    /// waiting payment and lists its change as an arrival until the wallet is opened again. What the screen shows the
    /// moment it says Synced must already be right.</summary>
    private static void CheckSyncedShowsTheWaitingPayments()
    {
        const ulong Before = 9_000_000_000_000, After = 2_000_000_000_000;
        string txid = SampleTxId(71);
        bool reopened = false;
        using var backend = new WalletRpcStandIn(method =>
        {
            reopened |= method == "open_wallet";
            ulong balance = reopened ? After : Before;
            var row = new { txid, type = reopened ? "pending" : "pool", amount = reopened ? 7_000_000_000_000UL : 1_000_000_000_000UL, timestamp = SampleEpoch };
            return method switch
            {
                "get_balance" => new { balance, unlocked_balance = balance },
                "get_height" => new { height = NodeAtTip.Height },
                "get_transfers" => reopened ? new { pending = new[] { row } } : new { pool = new[] { row } },
                _ => new { },
            };
        });
        WalletViewModel vm = WalletWithPayments();
        var service = new MoneroWalletService("unused");
        service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint), new CharSecret("file password"));
        vm.UseBackendForCheck(service);
        vm.ProbeNodeForCheck = (_, _) => Task.FromResult(NodeAtTip);
        vm.IsSynced = false;

        string atSynced = "never synced";
        bool right = false;
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(vm.IsSynced) && vm.IsSynced)
            {
                atSynced = $"{vm.UnlockedBalance}, [{string.Join(", ", vm.History.Select(r => r.Title + " " + r.AmountText))}]";
                right = reopened && vm.Balance == 2m && vm.UnlockedBalance == 2m && vm.History is [{ IsOutgoing: true, IsPending: true }];
            }
        };

        // With a payment on the way the wallet stays open as it is, and does not read as synced.
        vm.Sending = true;
        vm.RequestRefreshSoon();
        Run(vm.RefreshTickAsync());
        bool rested = !reopened && !vm.IsSynced;
        vm.Sending = false;
        vm.RequestRefreshSoon();
        Run(vm.RefreshTickAsync());
        Run(service.DisposeAsync().AsTask());
        Expect(rested && right,
            "Synced with a waiting payment ok: the wallet is opened again first, though not during a payment, and the balance and History are right the moment it shows.",
            $"Synced with a waiting payment: rested during a payment={rested}, opened again={reopened}, shown at Synced: {atSynced} ('{vm.SyncText}')");
    }

    /// <summary>An error as the answer of <see cref="WalletRpcStandIn"/>.</summary>
    private sealed record RpcFailure(int Code, string Message);

    /// <summary>Answers JSON-RPC calls on this computer in place of wallet-rpc, one at a time like it.</summary>
    private sealed class WalletRpcStandIn : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public WalletRpcStandIn(Func<string, object> answer)
            : this((method, _) => answer(method))
        {
        }

        public WalletRpcStandIn(Func<string, JsonElement, object> answer)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _ = Task.Run(() => ServeAsync(answer));
        }

        public Uri Endpoint { get; }

        public void Dispose() => _listener.Dispose();

        private async Task ServeAsync(Func<string, JsonElement, object> answer)
        {
            try
            {
                while (true)
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync();
                    using NetworkStream stream = client.GetStream();
                    var request = new List<byte>();
                    byte[] chunk = new byte[4096];
                    (string Method, JsonElement Asked)? call = null;
                    while (call is null)
                    {
                        int read = await stream.ReadAsync(chunk);
                        if (read == 0)
                        {
                            break;
                        }

                        request.AddRange(chunk.AsSpan(0, read));
                        call = CallOf(request.ToArray());
                    }

                    if (call is { } c)
                    {
                        object result = answer(c.Method, c.Asked);
                        byte[] body = result is RpcFailure error
                            ? JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id = "0", error = new { code = error.Code, message = error.Message } })
                            : JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id = "0", result });
                        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"));
                        await stream.WriteAsync(body);
                    }
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException)
            {
                // The check is over.
            }
        }

        /// <summary>Returns the method and its parameters once the whole JSON body has arrived.</summary>
        private static (string, JsonElement)? CallOf(byte[] request)
        {
            int end = request.AsSpan().IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                return null;
            }

            try
            {
                using JsonDocument body = JsonDocument.Parse(request.AsMemory(end + 4));
                return (body.RootElement.GetProperty("method").GetString()!,
                    body.RootElement.TryGetProperty("params", out JsonElement asked) ? asked.Clone() : JsonSerializer.SerializeToElement(new { }));
            }
            catch (JsonException)
            {
                return null; // more is on the way
            }
        }
    }

    private static void CheckLinkWithoutAmountTakesNone()
    {
        string asks = "monero:" + SampleAddress('5', 52) + "?tx_amount=3", asksNone = "monero:" + SampleAddress('5', 53) + "?recipient_name=Charity";
        WalletViewModel vm = Wallet();
        vm.SendAddress = asks;
        bool filled = vm.SendAmountText == "3";
        vm.SendAddress = asksNone;
        bool cleared = vm.SendAmountText.Length == 0;

        vm.SendAddress = asks;
        vm.SendAmountText = "2.5";
        vm.SendAddress = asksNone;
        bool typedStays = vm.SendAmountText == "2.5";
        Expect(filled && cleared && typedStays,
            "Payment links ok: a link without an amount does not keep the amount of the link before it, and a typed amount stays.",
            $"Payment links: filled={filled}, cleared={cleared}, typed amount stays={typedStays}");
    }

    /// <summary>What a link asked for belongs to whoever the link pays. The amount goes with that payee, however another one gets
    /// into the form, and an amount the user typed stays.</summary>
    private static void CheckLinkAmountGoesWithItsPayee()
    {
        string asks = "monero:" + SampleAddress('5', 52) + "?tx_amount=3";
        var others = new (string How, Action<WalletViewModel> Change)[]
        {
            ("another link", vm => vm.SendAddress = "monero:" + SampleAddress('5', 53)),
            ("a typed address", vm => vm.SendAddress = SampleAddress('5', 53)),
            ("an emptied field", vm => vm.SendAddress = string.Empty),
            ("a contact picked in the form", vm => vm.SelectedSendContact = vm.Profile.Contacts.First()),
            ("Pay in Contacts", vm => vm.PayContact(vm.Profile.Contacts.First())),
        };
        var failed = new List<string>();
        foreach ((string how, Action<WalletViewModel> change) in others)
        {
            foreach (string? typed in new[] { null, "2.5", "3" })
            {
                WalletViewModel vm = Wallet();
                vm.SendAddress = asks;
                bool filled = vm.SendAmountText == "3";
                if (typed is not null)
                {
                    vm.SendAmountText = string.Empty;
                    vm.SendAmountText = typed;
                }

                change(vm);
                if (!filled || vm.SendAmountText != (typed ?? string.Empty))
                {
                    failed.Add($"{how}, typed '{typed}': filled={filled}, left '{vm.SendAmountText}'");
                }
            }
        }

        WalletViewModel same = Wallet();
        same.SendAddress = asks;
        same.SendAddress = SampleAddress('5', 52) + " ";
        if (same.SendAmountText != "3")
        {
            failed.Add($"the same address with a space: left '{same.SendAmountText}'");
        }

        Expect(failed.Count == 0,
            "Amount of a link ok: it goes when the payee changes, and an amount typed by the user stays.",
            "Amount of a link: " + string.Join("; ", failed));
    }

    /// <summary>A payment opened for review while a pin or a skip is being saved keeps its backend, and the choice is taken
    /// back.</summary>
    private static void CheckPinRestartAsksAboutPaymentsAgain()
    {
        (WalletViewModel pin, WalletCredentials pinSecrets, _, _, _, TofuCounts pinCounts) = TofuWallet(TofuNode);
        pin.OpenManageCommand.Execute(null);
        Run(pin.PinCertificateCommand.ExecuteAsync(null));
        pin.SaveForCheck = () =>
        {
            pin.ShowSendConfirm = true; // Review was pressed before, and the payment is ready while the vault is written
            return Task.FromResult<string?>(null);
        };
        Run(pin.RemovePinCommand.ExecuteAsync(null));
        bool pinHeld = pinCounts.Restarts == 0 && pinSecrets.PinFor(TofuNode) == TofuShownPin && pin.ManageNoticeIsError && pin.ManageNotice == WalletViewModel.PaymentOpenedMeanwhile;

        (WalletViewModel skip, WalletCredentials skipSecrets, Dictionary<string, Func<DaemonProbe>> nodes, _, Func<long> advance, TofuCounts skipCounts) = TofuWallet(TofuNode);
        nodes[TofuNode] = () => throw new NodeCertificateChangedException(PinOther);
        NodeGoesQuiet(skip, advance, 1);
        skip.OpenManageCommand.Execute(null);
        skip.SaveForCheck = () =>
        {
            skip.ShowSendConfirm = true;
            return Task.FromResult<string?>(null);
        };
        Run(skip.SkipCertificateCommand.ExecuteAsync(null));
        bool skipHeld = skipCounts.Restarts == 0 && !skipSecrets.IsUnchecked(TofuNode) && skip.ManageNoticeIsError && skip.ManageNotice == WalletViewModel.PaymentOpenedMeanwhile;

        Expect(pinHeld && skipHeld,
            "Pin and payment ok: a payment opened while a pin or a skip is saved keeps its backend, and the choice is taken back.",
            $"Pin and payment: removal held={pinHeld} ({pinCounts.Restarts} restarts, '{pin.ManageNotice}'), skip held={skipHeld} ({skipCounts.Restarts} restarts, '{skip.ManageNotice}')");
    }

    /// <summary>A restart counts as a start from its first step, so a node picked while the old backend still stops is
    /// refused instead of saved and not used.</summary>
    private static void CheckNodeSwitchWaitsForARestart()
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _) = NodeWallet();
        var scan = new TaskCompletionSource();
        vm.RefreshScanForCheck = _ => scan.Task;
        Task refresh = vm.RefreshCommand.ExecuteAsync(null); // the restart waits for this refresh
        vm.SaveForCheck = () => Task.FromResult<string?>(null);
        secrets.RestoreHeight = 1_600_000;
        vm.OpenManageCommand.Execute(null);
        vm.InfoShown = true;
        vm.NewRestoreHeightText = "1500000";
        Task restart = vm.SetRestoreHeightCommand.ExecuteAsync(null);
        bool restarting = !restart.IsCompleted && secrets.RestoreHeight == 1_500_000;
        vm.NodeAddress = NodeTyped;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool refused = secrets.DaemonAddress == NodeStart && vm.ManageNoticeIsError && vm.ManageNotice.StartsWith("This wallet is still starting.", StringComparison.Ordinal);
        string said = vm.ManageNotice;

        // The backend still reads as ready, but a payment built now would belong to one that is about to go.
        vm.SendAddress = SampleAddress('5', 72);
        vm.SendAmountText = "0.1";
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool noReview = vm.IsReady && vm.SendResult == WalletViewModel.RestartingText;
        vm.SendResult = string.Empty;
        Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
        noReview &= vm.SendResult == WalletViewModel.RestartingText;
        Run(vm.OpenSignedCommand.ExecuteAsync(null));
        noReview &= vm.OfflineNotice == WalletViewModel.RestartingText;

        Task closed = vm.DisposeAsync().AsTask(); // a lock ends the restart where it waits
        scan.SetResult();
        Run(Task.WhenAll(closed, restart, refresh));
        Expect(restarting && refused && noReview,
            "Restart under way ok: a node switch, Review, Send max and a signed payment are refused until the wallet has started again.",
            $"Restart under way: restarting={restarting}, node switch refused={refused} ({secrets.DaemonAddress}, '{said}'), Review, Send max and a signed payment refused={noReview} ('{vm.SendResult}', '{vm.OfflineNotice}')");
    }

    /// <summary>A payment opened for review while a new restore height is being saved keeps its backend, and the height is taken
    /// back, with the password that goes with it.</summary>
    private static void CheckRestoreHeightAsksAboutPaymentsAgain()
    {
        (WalletViewModel vm, WalletCredentials secrets, _, _, _) = NodeWallet();
        int restarts = 0, saves = 0;
        vm.RestartForCheck = () =>
        {
            restarts++;
            return Task.CompletedTask;
        };
        vm.SaveForCheck = () =>
        {
            vm.ShowSendConfirm = ++saves == 1; // the payment is ready while the vault is written
            return Task.FromResult<string?>(null);
        };
        (secrets.RestoreHeight, secrets.EphemeralWalletPassword) = (1_600_000, "ABCDEF");
        vm.OpenManageCommand.Execute(null);
        vm.InfoShown = true;
        vm.NewRestoreHeightText = "1500000";
        Run(vm.SetRestoreHeightCommand.ExecuteAsync(null));
        Expect(restarts == 0 && saves == 2 && secrets is { RestoreHeight: 1_600_000, FirstRestoreHeight: null, EphemeralWalletPassword: "ABCDEF" }
               && vm.RestoreHeightNoticeIsWarning && vm.RestoreHeightNotice.StartsWith("A payment is being confirmed or sent.", StringComparison.Ordinal),
            "Restore height and payment ok: a payment opened while the height is saved keeps its backend, and the height is taken back.",
            $"Restore height and payment: {restarts} restarts, {saves} saves, height {secrets.RestoreHeight}, first {secrets.FirstRestoreHeight}, '{vm.RestoreHeightNotice}'");
    }

    /// <summary>The files of the scan wait in memory while a restarted backend opens with them. A lock that comes before it has,
    /// or a start that fails, must not lose them: the lock hands them to the profile, and Retry goes on from them.</summary>
    private static void CheckScanOutlivesAStartThatDoesNotEnd()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the stand-in for monero-wallet-rpc is a shell script
        }

        var failed = new List<string>();
        foreach (bool startFails in new[] { false, true })
        {
            string dir = Directory.CreateTempSubdirectory("xrt-start-").FullName;
            string path = Path.Combine(dir, "wallets.dat"), program = Path.Combine(dir, "monero-wallet-rpc");
            AppSettings settings = AppServices.Instance.Settings;
            (bool Keep, string Program, bool Tor) before = (settings.KeepSyncProgress, settings.WalletRpcBinaryPath, settings.UseBuiltInTor);
            try
            {
                // It says its version, and then never becomes ready, or ends at once.
                File.WriteAllText(program, "#!/bin/sh\ncase \"$*\" in *--version*) echo \"Monero 'Fluorine Fermi' (v0.18.4.0-release)\"; exit 0;; esac\n" + (startFails ? "exit 1\n" : "exec sleep 60\n"));
                File.SetUnixFileMode(program, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                AppServices.Instance.PinProgram(program);
                (settings.KeepSyncProgress, settings.WalletRpcBinaryPath, settings.UseBuiltInTor) = (true, program, false);
                const string Password = "granite-otter-lantern-41";
                using (PinnedSecret main = PinnedSecret.FromPassword(Password.ToCharArray()))
                {
                    VaultStore.Create(path, main, new WalletCredentials
                    {
                        Name = "Daily", Network = MoneroNetwork.Stagenet, Mnemonic = "sample words", Address = SampleAddress('5', 4),
                        DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
                    }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
                }

                using PinnedSecret open = PinnedSecret.FromPassword(Password.ToCharArray());
                var profile = new ProfileViewModel(VaultStore.Load(path).OpenSession(open)!);
                WalletViewModel vm = WalletViewModel.ForPreview(profile, profile.Profile.ActiveWallet!);
                var scan = new WalletFiles([1, 2, 3], [4, 5, 6], SampleAddress('5', 4));
                int takes = 0;
                vm.TakeFilesForCheck = () => Task.FromResult(takes++ == 0 ? scan : null); // then the backend is gone
                Task restart = vm.RestartBackendForCheck();
                bool opens = !Finished(restart, startFails ? 60 : 1) && vm.Status.StartsWith("Opening the wallet where its scan ended", StringComparison.Ordinal);
                if (startFails)
                {
                    opens = vm.StartupFailed;
                    Run(vm.RetryStartupCommand.ExecuteAsync(null), 60); // it fails again, and still has them
                }

                Run(Task.WhenAll(vm.DisposeAsync().AsTask(), restart), 60); // the lock
                if (!opens || profile.TakenCountForCheck != 1 || scan.Cache.All(b => b == 0) || scan.Keys.All(b => b == 0))
                {
                    failed.Add($"{(startFails ? "the start fails" : "a lock while it opens")}: got there={opens} ('{vm.Status}'), handed to the profile={profile.TakenCountForCheck}, zeroed={scan.Cache.All(b => b == 0)}");
                }

                Run(profile.LockAsync(), 60);
            }
            finally
            {
                (settings.KeepSyncProgress, settings.WalletRpcBinaryPath, settings.UseBuiltInTor) = before;
                settings.PinnedPrograms.Remove(program);
                try { Directory.Delete(dir, recursive: true); } catch (IOException) { /* a temporary folder left behind is harmless */ }
            }
        }

        Expect(failed.Count == 0,
            "Scan of a restart ok: it is there until the new backend has opened, for a lock and for Retry.",
            "Scan of a restart: " + string.Join("; ", failed));
    }

    /// <summary>A lock that comes while a restart is taking the files of its backend still hands them to the profile, which
    /// keeps the sync progress.</summary>
    private static void CheckLockDuringARestartKeepsSyncProgress()
    {
        string dir = Directory.CreateTempSubdirectory("xrt-restart-").FullName;
        string path = Path.Combine(dir, "wallets.dat");
        AppSettings settings = AppServices.Instance.Settings;
        bool keepBefore = settings.KeepSyncProgress;
        try
        {
            const string Password = "granite-otter-lantern-41";
            using (PinnedSecret main = PinnedSecret.FromPassword(Password.ToCharArray()))
            {
                VaultStore.Create(path, main, new WalletCredentials
                {
                    Name = "Daily", Network = MoneroNetwork.Stagenet, Mnemonic = "sample words", Address = SampleAddress('5', 4),
                    DaemonAddress = "http://127.0.0.1:38081", EphemeralWalletPassword = "ABCDEF",
                }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
            }

            settings.KeepSyncProgress = true;
            using PinnedSecret open = PinnedSecret.FromPassword(Password.ToCharArray());
            var profile = new ProfileViewModel(VaultStore.Load(path).OpenSession(open)!);
            WalletViewModel vm = WalletViewModel.ForPreview(profile, profile.Profile.ActiveWallet!);
            var take = new TaskCompletionSource<WalletFiles?>();
            int takes = 0;
            vm.TakeFilesForCheck = () => takes++ == 0 ? take.Task : Task.FromResult<WalletFiles?>(null); // then the backend is gone
            Task restart = vm.RestartBackendForCheck();
            Task closed = vm.DisposeAsync().AsTask(); // the lock comes while the files are being taken
            take.SetResult(new WalletFiles([1], [2], SampleAddress('5', 4)));
            Run(Task.WhenAll(closed, restart));
            Expect(takes > 0 && profile.TakenCountForCheck == 1,
                "Lock during a restart ok: the sync progress it was taking still goes to the profile.",
                $"Lock during a restart: takes={takes}, handed to the profile={profile.TakenCountForCheck}");
            Run(profile.LockAsync());
        }
        finally
        {
            settings.KeepSyncProgress = keepBefore;
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { /* a temporary folder left behind is harmless */ }
        }
    }
}
