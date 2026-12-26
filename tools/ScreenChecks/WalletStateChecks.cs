using System.Net;
using System.Net.Sockets;
using System.Text;
using Avalonia.Controls;
using Xrypt.App;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Logging;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks the state of a wallet across rebuilds, node switches, clocks, locks and payments.</summary>
internal static partial class Program
{
    private static void CheckWalletState()
    {
        CheckSentPaymentsOutliveTheLock();
        CheckALockDuringABroadcastKeepsItsWarning();
        CheckReviewKeepsThePaymentToCheck();
        CheckSyncedFollowsTheNode();
        CheckRetryOutlivesTheClosedCallout();
        CheckAccountSwitchShowsThatAccount();
        CheckSchedulesFollowTheMonotonicClock();
        CheckNetworkLabelFollowsANodeSwitch();
        CheckLookalikeCoversEveryRecipient();
        CheckRowsOfOneTransactionOpenApart();
        CheckWaitingPayments();
    }

    /// <summary>Checks that one transaction paying two addresses of this wallet gives two History rows, that a rebuild keeps
    /// only the open one open with the note being typed, and that a pending payment stays open once mined.</summary>
    private static void CheckRowsOfOneTransactionOpenApart()
    {
        WalletViewModel vm = Wallet();
        long now = SampleEpoch;
        string txid = SampleTxId(91);
        TransferEntry To(uint minor) => new()
        {
            TxId = txid, Type = "in", Amount = 1_000_000_000_000UL + minor, Height = 1_712_390, Timestamp = (ulong)(now - 900),
            SubaddrIndex = new SubaddressIndex { Major = 0, Minor = minor },
        };

        vm.SetHistory([To(1), To(2)]);
        HistoryRow second = vm.History.First(r => r.Entry.SubaddrIndex.Minor == 2);
        vm.ToggleRowCommand.Execute(second);
        second.NoteDraft = "For the shop address";
        vm.SetHistory([To(1), To(2)]);
        HistoryRow a = vm.History.First(r => r.Entry.SubaddrIndex.Minor == 1), b = vm.History.First(r => r.Entry.SubaddrIndex.Minor == 2);
        bool apart = !a.IsExpanded && a.NoteDraft.Length == 0 && b.IsExpanded && b.NoteDraft == "For the shop address";

        string sent = SampleTxId(92);
        vm.SetHistory([new TransferEntry { TxId = sent, Type = "pending", Amount = 5, Height = 0, Timestamp = (ulong)now }]);
        vm.ToggleRowCommand.Execute(vm.History[0]);
        vm.History[0].NoteDraft = "Rent";
        vm.SetHistory([new TransferEntry { TxId = sent, Type = "out", Amount = 5, Height = 1_712_404, Timestamp = (ulong)now }]);
        bool minedStaysOpen = vm.History[0].IsExpanded && vm.History[0].NoteDraft == "Rent";

        Expect(apart && minedStaysOpen,
            "History rows ok: two rows of one transaction open separately, and a mined payment stays open with its draft.",
            $"History rows: apart={apart} (first open={a.IsExpanded}, '{a.NoteDraft}'; second open={b.IsExpanded}, '{b.NoteDraft}'), mined stays open={minedStaysOpen}");
    }

    /// <summary>Checks that the lookalike warning of the form looks at every recipient instead of the first alone, names the
    /// one resembling a known address, and follows the address of a recipient as it is typed, added or removed.</summary>
    private static void CheckLookalikeCoversEveryRecipient()
    {
        WalletViewModel vm = Wallet();
        string paid = SampleAddress('7', 85);
        vm.NoteKnown(0, [(paid, "an address you have paid before")]);
        vm.SendAddress = SampleAddress('4', 86);
        bool cleanAlone = vm.SendAddressLookalike.Length == 0;

        int raised = 0;
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(WalletViewModel.SendAddressLookalike))
            {
                raised++;
            }
        };
        vm.AddRecipientCommand.Execute(null);
        vm.ExtraRecipients[0].Address = Lookalike(paid, 8601);
        string warning = vm.SendAddressLookalike;
        bool named = raised >= 2 && warning.StartsWith("Recipient 2: ", StringComparison.Ordinal)
                     && warning.Contains("an address you have paid before", StringComparison.Ordinal);

        RecipientRow gone = vm.ExtraRecipients[0];
        vm.RemoveRecipientCommand.Execute(gone);
        bool goneWithIt = vm.SendAddressLookalike.Length == 0;
        int before = raised;
        gone.Address = Lookalike(paid, 8603); // a removed row no longer counts
        bool notFollowed = raised == before;

        vm.SendAddress = Lookalike(paid, 8602);
        bool plainForOne = vm.SendAddressLookalike.Length > 0 && !vm.SendAddressLookalike.StartsWith("Recipient", StringComparison.Ordinal);

        Expect(cleanAlone && named && goneWithIt && notFollowed && plainForOne,
            "Lookalike ok: every recipient of the form is checked, and the one resembling a known address is named.",
            $"Lookalike on the form: clean alone={cleanAlone}, recipient 2 named={named} ('{warning}'), gone with its row={goneWithIt}, " +
            $"removed row not followed={notFollowed}, plain for one recipient={plainForOne}");
    }

    /// <summary>Checks that a wallet switched live to a node of the other kind (the user's own test chain or not) restarts so
    /// its network label follows, that a node which cannot be asked changes nothing, and that a payment in flight holds it back.</summary>
    private static void CheckNetworkLabelFollowsANodeSwitch()
    {
        var secrets = new WalletCredentials { Name = "Main", Network = MoneroNetwork.Mainnet, DaemonAddress = "http://127.0.0.1:18081" };
        WalletViewModel vm = Fill(WalletViewModel.ForPreview(secrets));
        vm.IsLocalTestChain = true; // opened on a local regtest node first
        bool regtestFirst = vm.NetworkLabel.StartsWith("Regtest", StringComparison.Ordinal) && !vm.IsMainnetWallet;
        int restarts = 0;
        LocalTestChain answer = LocalTestChain.No;
        vm.ProbeTestChain = (_, _, _) => Task.FromResult(answer);
        vm.RestartForCheck = () =>
        {
            restarts++;
            vm.IsLocalTestChain = false; // the kind the relaunch finds for the new node
            return Task.CompletedTask;
        };

        vm.NodeAddress = "http://127.0.0.1:18089";
        vm.Sending = true;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool held = restarts == 0 && vm.ManageNoticeIsError && vm.ManageNotice.StartsWith("A payment is being confirmed or sent", StringComparison.Ordinal);
        vm.Sending = false;

        answer = LocalTestChain.Unknown;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool unknownLeft = restarts == 0 && vm.IsLocalTestChain;

        answer = LocalTestChain.No;
        Run(vm.ApplyNodeCommand.ExecuteAsync(null));
        bool restarted = restarts == 1 && vm.IsMainnetWallet && vm.NetworkLabel == "Mainnet" && secrets.DaemonAddress == "http://127.0.0.1:18089";

        Expect(regtestFirst && held && unknownLeft && restarted,
            "Network label ok: a node of the other kind restarts the wallet, an unknown one does not, and a payment in flight holds it.",
            $"Network label: regtest first={regtestFirst}, held while sending={held} ('{vm.ManageNotice}'), unknown left alone={unknownLeft}, restarted once={restarted} ({restarts}, '{vm.NetworkLabel}')");
    }

    /// <summary>Checks that the refresh schedule and the idle lock run on the monotonic clock, so an injected clock moves them
    /// and the clock of the computer does not.</summary>
    private static void CheckSchedulesFollowTheMonotonicClock()
    {
        WalletViewModel vm = Wallet();
        long t = 1_000_000;
        vm.Clock = () => t;
        vm.RequestRefreshSoon();
        vm.RefreshForCheck = () => Task.CompletedTask;
        bool dueAtOnce = vm.RefreshDueForCheck;
        Run(vm.RefreshTickAsync());
        bool thenWaits = !vm.RefreshDueForCheck;
        t += SteadyClock.DelayTicks(601_000); // beyond the longest interval
        bool dueLater = vm.RefreshDueForCheck;

        ProfileViewModel profile = vm.Profile;
        long p = 5_000_000;
        profile.Clock = () => p;
        profile.NotifyActivity();
        p += SteadyClock.DelayTicks(60_000);
        TimeSpan left = profile.LockRemaining(10);
        bool nineLeft = Math.Abs((left - TimeSpan.FromMinutes(9)).TotalMilliseconds) < 1000;

        // Once the time is over (a sleep can end it), input does not bring it back before the lock has seen it.
        int limit = AppServices.Instance.AutoLockMinutes;
        profile.NotifyActivity();
        p += SteadyClock.DelayTicks((limit * 60_000) + 1000);
        profile.NotifyActivity();
        bool staysDue = limit > 0 && profile.LockRemaining(limit) <= TimeSpan.Zero;

        Expect(dueAtOnce && thenWaits && dueLater && nineLeft && staysDue,
            "Clock ok: refreshes and the idle lock follow the monotonic clock.",
            $"Clock: due at once={dueAtOnce}, then waits={thenWaits}, due after the interval={dueLater}, idle lock left={left}, input after the limit leaves it due={staysDue} (limit {limit})");
    }

    /// <summary>Checks that an account switch removes the figures of the last account at once, even while a refresh holds the
    /// gate, and that a refresh running at that moment does not delay the "refresh now" it asked for by an interval.</summary>
    private static void CheckAccountSwitchShowsThatAccount()
    {
        WalletViewModel vm = WalletCoins(); // a frozen coin, so the Frozen pill shows
        bool frozenFirst = vm.HasFrozen && vm.CoinsSummary.Length > 0;
        vm.Accounts.Add(new AccountChoice(1, "Reserve"));
        vm.RefreshGateForCheck.Wait(); // a refresh of the first account is in flight
        vm.SelectedAccount = vm.Accounts[1];
        bool cleared = vm.Balance == 0m && vm.UnlockedBalance == 0m && vm.History.Count == 0 && vm.Coins.Count == 0
                       && frozenFirst && vm.FrozenAtomic == 0 && !vm.HasFrozen && vm.CoinsSummary.Length == 0;
        vm.RefreshGateForCheck.Release();

        vm.RefreshForCheck = () =>
        {
            vm.RequestRefreshSoon(); // the switch arrives while this refresh runs
            return Task.CompletedTask;
        };
        Run(vm.RefreshTickAsync());
        bool stillDue = vm.RefreshDueForCheck;
        vm.RefreshForCheck = () => Task.CompletedTask;
        Run(vm.RefreshTickAsync());
        bool thenPaced = !vm.RefreshDueForCheck;

        Expect(cleared && stillDue && thenPaced,
            "Account switch ok: the figures of the last account go at once, and a refresh asked for during another stays due.",
            $"Account switch: cleared={cleared} (balance {vm.Balance}, frozen {vm.FrozenAtomic}, coins '{vm.CoinsSummary}'), still due after a refresh it interrupted={stillDue}, paced after a plain one={thenPaced}");
    }

    /// <summary>Checks that closing the callout about a failed backend leaves a way to restart it, since Refresh in the header
    /// becomes Retry (Ctrl+R as well) and the sync line still says what happened.</summary>
    private static void CheckRetryOutlivesTheClosedCallout()
    {
        const string Stopped = "The wallet backend stopped on its own. Press Retry to start it again.";
        WalletViewModel vm = Wallet();
        vm.IsReady = false;
        vm.ShowStartupFailure(Stopped);
        Window window = ShowWallet(vm);
        Border callout = Find<Border>(window, "Wallet.StartupFailed");
        bool shownFirst = callout.IsVisible;
        Xrypt.App.CloseButtons.CloseButtonOf(callout)?.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        Settle();

        Button refresh = Find<Button>(window, "Wallet.Refresh");
        bool closed = !callout.IsVisible;
        bool retryLeft = refresh.IsEnabled && Avalonia.Automation.AutomationProperties.GetName(refresh) == "Retry" && vm.CanRefresh;
        bool said = Find<TextBlock>(window, "Wallet.SyncText").Text == Stopped;
        window.Close();

        Expect(shownFirst && closed && retryLeft && said,
            "Retry ok: with the failure callout closed, Refresh in the header restarts the backend and the sync line says why.",
            $"Retry after closing the callout: shown first={shownFirst}, closed={closed}, retry left={retryLeft}, said={said}");
    }

    /// <summary>Checks that a payment sent before the last lock can still be proven. The vault keeps its key and recipients,
    /// so History names whom it paid and Prove this payment finds its key with no backend that remembers it.</summary>
    private static void CheckSentPaymentsOutliveTheLock()
    {
        var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
        string txid = SampleTxId(61), payee = SampleAddress('5', 62), key = SampleTxId(63);
        secrets.RecordPayment(txid, new SentPayment
        {
            TxKey = key,
            Destinations = { new SentDestination { Address = payee, Amount = 2_000_000_000_000 } },
        });
        WalletViewModel vm = Fill(WalletViewModel.ForPreview(secrets));
        long now = SampleEpoch;
        vm.SetHistory([new TransferEntry { TxId = txid, Type = "out", Amount = 2_000_000_000_000, Fee = 30_000_000, Height = 1_712_390, Timestamp = (ulong)(now - 600) }]);

        HistoryRow row = vm.History.First(r => r.TxId == txid);
        bool payeeShown = row.HasDestinations && row.Entry.Destinations is [{ } d] && d.Address == payee;

        vm.VerifyTxId = txid.ToUpperInvariant();
        Run(vm.FetchTxKeyCommand.ExecuteAsync(null)); // with no backend, wallet-rpc cannot answer
        bool keyFound = vm.VerifyTxKey == key && vm.VerifyResult.Length == 0;

        vm.VerifyTxKey = string.Empty;
        Run(vm.ProveRowCommand.ExecuteAsync(row));
        bool proveFilled = vm.SelectedTab == 4 && vm.VerifyAddress == payee && vm.VerifyTxKey == key;

        Expect(payeeShown && keyFound && proveFilled,
            "Sent payments ok: History names whom an earlier payment paid, and its proof key comes from the vault.",
            $"Sent payments: payee shown={payeeShown}, key found={keyFound} ('{vm.VerifyResult}'), prove filled={proveFilled}");
    }

    /// <summary>Checks that a lock during a broadcast removes the screen at once but stops the wallet only once the broadcast
    /// has returned, and that a payment whose broadcast did not return stays marked in the vault with its warning on the next
    /// wallet screen until the user confirms the check and clears the mark.</summary>
    private static void CheckALockDuringABroadcastKeepsItsWarning()
    {
        WalletViewModel vm = Wallet();
        ProfileViewModel profile = vm.Profile;
        bool locking = false;
        profile.Locking += _ => locking = true;
        vm.RelayingForCheck(true);
        Task lockTask = profile.LockAsync();
        bool screenWent = locking && profile.IsLocked;
        bool waited = !Finished(lockTask, 1) && !vm.IsDisposedForCheck;
        vm.RelayingForCheck(false);
        bool stopped = Finished(lockTask, 10) && vm.IsDisposedForCheck;

        var secrets = new WalletCredentials { Name = "Daily", Network = MoneroNetwork.Stagenet };
        WalletViewModel sender = Fill(WalletViewModel.ForPreview(secrets));
        string txid = SampleTxId(71), payee = SampleAddress('5', 72);
        sender.PreparedForCheck(
            new TransferResult { TxHash = txid, TxKey = SampleTxId(73), Amount = 1_000_000_000_000, Fee = 30_000_000, TxMetadata = "00" },
            [new SentDestination { Address = payee, Amount = 1_000_000_000_000 }]);
        Run(sender.ConfirmSendCommand.ExecuteAsync(null)); // with no backend the broadcast fails
        bool marked = secrets.Payments.TryGetValue(txid, out SentPayment? kept) && kept.NeedsCheck && sender.SendNeedsCheck && !sender.Relaying;

        WalletViewModel next = WalletViewModel.ForPreview(secrets); // stands for the next unlock
        bool shownAgain = next.SendNeedsCheck && next.SendResult.Contains(txid, StringComparison.Ordinal);
        next.IsSynced = true;
        next.WholeHistoryForCheck = _ => Task.FromResult<IReadOnlyList<TransferEntry>>([new TransferEntry { TxId = txid, Type = "pending" }]); // History lists it, so one press records the check
        Run(next.DismissSendResultCommand.ExecuteAsync(null));
        bool cleared = next.SendSucceeded && next.SendResult.Contains("lists this payment as sent", StringComparison.Ordinal) && !secrets.Payments[txid].NeedsCheck;
        next.CloseSendResultCommand.Execute(null);
        cleared &= next.SendResult.Length == 0;
        bool goneForGood = !WalletViewModel.ForPreview(secrets).SendNeedsCheck;

        Expect(screenWent && waited && stopped && marked && shownAgain && cleared && goneForGood,
            "Broadcast and lock ok: the lock waits for a broadcast, and a payment to check shows again afterward until it is checked.",
            $"Broadcast and lock: screen went={screenWent}, waited={waited}, stopped after={stopped}, marked={marked}, " +
            $"shown again={shownAgain}, cleared={cleared}, gone for good={goneForGood}");
    }

    /// <summary>Checks that while a payment that may have gone out waits to be checked, Review, Send max and Pay leave its
    /// warning and txid on screen, so a second payment cannot pay twice.</summary>
    private static void CheckReviewKeepsThePaymentToCheck()
    {
        WalletViewModel vm = Wallet();
        string warning = $"Broadcast failed: the node timed out. Look for txid {SampleTxId(74)} in History before you send again.";
        vm.SendResult = warning;
        vm.SendOutcome = SendOutcome.NeedsCheck;
        vm.SendAddress = SampleAddress('5', 31);
        vm.SendAmountText = "0.5";
        bool disabled = !vm.CanReview;

        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
        vm.PayContact(vm.Profile.Contacts[1]);
        bool kept = vm.SendResult == warning && vm.SendNeedsCheck && !vm.ShowSendConfirm && vm.SendAddress == SampleAddress('5', 31);

        Run(vm.DismissSendResultCommand.ExecuteAsync(null));
        bool enabledAfter = vm.CanReview && vm.SendResult.Length == 0;

        Expect(disabled && kept && enabledAfter,
            "Payment to check ok: Review, Send max and Pay keep its warning until it is checked.",
            $"Payment to check: review disabled={disabled}, warning kept={kept} ('{vm.SendResult}'), enabled after checking={enabledAfter}");
    }

    /// <summary>Checks that "Synced" follows what the node reports. A node still downloading the chain is not the tip of the
    /// network, so a wallet caught up with it is not synced, and a real restore height above its height is not refused as a typo.</summary>
    private static void CheckSyncedFollowsTheNode()
    {
        WalletViewModel vm = Wallet();
        vm.Height = 1_900_100;
        vm.ApplyDaemonProbe(new DaemonProbe(1_900_000, 3_800_000, Synchronized: false, SynchronizedKnown: true));
        bool behind = !vm.IsSynced && vm.SyncText == "The node is still syncing (1,900,000 of 3,800,000)";
        vm.Height = 3_800_000;
        vm.ApplyDaemonProbe(new DaemonProbe(3_800_000, 0, Synchronized: true, SynchronizedKnown: true));
        bool synced = vm.IsSynced && vm.SyncText.StartsWith("Synced", StringComparison.Ordinal);
        vm.ApplyDaemonProbe(new DaemonProbe(3_800_000, 0, Synchronized: true, SynchronizedKnown: false)); // a node that does not report it
        bool oldNode = vm.IsSynced;

        const string Syncing = "{\"status\":\"OK\",\"height\":1900000,\"target_height\":3800000,\"synchronized\":false}";
        const string CaughtUp = "{\"status\":\"OK\",\"height\":1900000,\"target_height\":0,\"synchronized\":true}";
        string AddFrom(string answer)
        {
            using var node = new CannedNode(answer);
            var add = new AddWalletViewModel(ProfileViewModel.ForPreview(SampleProfile()))
            {
                Mode = 1, NetworkIndex = 0, Name = "Restored", DaemonAddress = node.Url, ImportMnemonic = TwentyFiveWords,
                RestoreMode = 1, RestoreHeightText = "3150000",
            };
            return Finished(add.AddCommand.ExecuteAsync(null), 20) ? add.Error : "still running after 20 s";
        }

        string whileSyncing = AddFrom(Syncing);
        string caughtUp = AddFrom(CaughtUp);
        bool notATypo = whileSyncing.StartsWith("The node is still syncing", StringComparison.Ordinal);
        bool typo = caughtUp.Contains("is past the current tip of the chain (1,900,000)", StringComparison.Ordinal);

        Expect(behind && synced && oldNode && notATypo && typo,
            "Node sync ok: a node still syncing reads as such, and a restore height above its height is not called a typo.",
            $"Node sync: behind={behind} ('{vm.SyncText}'), synced={synced}, silent node synced={oldNode}, " +
            $"height while syncing='{whileSyncing}', height when caught up='{caughtUp}'");
    }

    /// <summary>Serves a node on this computer that answers every request with <paramref name="body"/>, as get_info.</summary>
    private sealed class CannedNode : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _serve;

        public CannedNode(string body)
        {
            _listener.Start();
            byte[] content = Encoding.UTF8.GetBytes(body);
            byte[] head = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n");
            _serve = Task.Run(async () =>
            {
                while (!_stop.IsCancellationRequested)
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    NetworkStream stream = client.GetStream();
                    var reader = new StreamReader(stream, Encoding.ASCII);
                    while (!string.IsNullOrEmpty(await reader.ReadLineAsync(_stop.Token)))
                    {
                        // The request line and headers.
                    }

                    await stream.WriteAsync(head, _stop.Token);
                    await stream.WriteAsync(content, _stop.Token);
                }
            });
        }

        public string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            try { _serve.Wait(TimeSpan.FromSeconds(2)); } catch { /* already stopped */ }
            _stop.Dispose();
        }
    }
}
