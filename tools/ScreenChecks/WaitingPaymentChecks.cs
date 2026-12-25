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
        CheckOnePressNeedsAListedPayment();
        CheckPaymentToCheckNamesItsAccount();
        CheckFailedSendMaxNamesItsTransactions();
        CheckSyncedWaitsForTheWaitingPayments();
        CheckSilentNodeKeepsTheHold();
        CheckSyncedShowsTheWaitingPayments();
        CheckLinkWithoutAmountTakesNone();
        CheckPinRestartAsksAboutPaymentsAgain();
        CheckNodeSwitchWaitsForARestart();
        CheckLockDuringARestartKeepsSyncProgress();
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
            if (vm.SendNeedsCheck)
            {
                failed.Add($"listed as {listed}, one press left the warning");
            }
        }

        foreach (string? missing in new[] { null, "failed", "unreadable" })
        {
            WalletViewModel vm = With(missing);
            Press(vm);
            bool kept = vm.SendNeedsCheck && !vm.CanReview && vm.SendResultDetail.EndsWith(WalletViewModel.NotListedText, StringComparison.Ordinal);
            Press(vm);
            if (!kept || vm.SendNeedsCheck)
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

    private static void CheckFailedSendMaxNamesItsTransactions()
    {
        string[] ids = [SampleTxId(71), SampleTxId(74)];
        WalletViewModel vm = WalletWithPayments();
        vm.PreparedForCheck(new SweepAllResult { TxHashList = [.. ids], TxKeyList = [SampleTxId(73), SampleTxId(76)], AmountList = [5, 6], FeeList = [1, 1], TxMetadataList = ["00", "00"] },
            SampleAddress('5', 72));
        Run(vm.ConfirmSendCommand.ExecuteAsync(null)); // with no backend the broadcast fails
        Expect(vm.SendNeedsCheck && ids.All(id => vm.SendResult.Contains(id, StringComparison.Ordinal)),
            "Failed Send max ok: the message names the transactions that may have left.",
            $"Failed Send max: '{vm.SendResult}'");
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
        bool held = vm.SendResult == WalletViewModel.WaitForPoolReadText;
        vm.SendResult = string.Empty;
        Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
        held &= vm.SendResult == WalletViewModel.WaitForPoolReadText;
        vm.PoolReadDueForCheck = false;
        vm.ApplyDaemonProbe(NodeAtTip);
        Run(vm.ReviewSendCommand.ExecuteAsync(null));
        bool goesOn = vm.SendResult != WalletViewModel.WaitForPoolReadText;
        Expect(waits && held && goesOn && vm.IsSynced,
            "Synced ok: it does not show, and no payment is prepared, before the payments that wait in the node were read with every coin known.",
            $"Synced: waits={waits}, Review and Send max held={held}, Review goes on after={goesOn}, synced after={vm.IsSynced} ('{vm.SyncText}')");
    }

    /// <summary>A node that does not answer says nothing about whether the scan is done, so the payments that wait are not
    /// taken for read: Review and Send max stay held once the scan has reached the last height a node reported, and before
    /// any node has reported one. While the scan is known to be behind, they work as before.</summary>
    private static void CheckSilentNodeKeepsTheHold()
    {
        static (bool Review, bool Max) Held(WalletViewModel vm)
        {
            vm.SendAddress = SampleAddress('5', 72);
            vm.SendAmountText = "0.1";
            vm.SendResult = string.Empty;
            Run(vm.ReviewSendCommand.ExecuteAsync(null));
            bool review = vm.SendResult == WalletViewModel.WaitForPoolReadText;
            vm.SendResult = string.Empty;
            Run(vm.ReviewSendMaxCommand.ExecuteAsync(null));
            return (review, vm.SendResult == WalletViewModel.WaitForPoolReadText);
        }

        WalletViewModel vm = Wallet();
        vm.PoolReadDueForCheck = true;
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) noHeightYet = Held(vm);
        vm.Height = NodeAtTip.Height - 500;
        vm.ApplyDaemonProbe(NodeAtTip);
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) behind = Held(vm);
        vm.Height = NodeAtTip.Height; // the scan ends while the node is silent, or before its next answer is read
        (bool Review, bool Max) atTipBeforeTheNextCheck = Held(vm);
        vm.ApplyDaemonProbe(default);
        (bool Review, bool Max) atTipSilent = Held(vm);
        vm.PoolReadDueForCheck = false;
        (bool Review, bool Max) read = Held(vm);
        Expect(noHeightYet == (true, true) && behind == (false, false) && atTipBeforeTheNextCheck == (true, true)
               && atTipSilent == (true, true) && read == (false, false),
            "Silent node ok: a node that does not answer does not let a payment be prepared before the waiting ones were read.",
            $"Silent node (Review, Send max held): no height yet={noHeightYet}, behind={behind}, at tip before a check={atTipBeforeTheNextCheck}, at tip silent={atTipSilent}, after the read={read}");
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

    /// <summary>Answers JSON-RPC calls on this computer in place of wallet-rpc.</summary>
    private sealed class WalletRpcStandIn : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public WalletRpcStandIn(Func<string, object> answer)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _ = Task.Run(() => ServeAsync(answer));
        }

        public Uri Endpoint { get; }

        public void Dispose() => _listener.Dispose();

        private async Task ServeAsync(Func<string, object> answer)
        {
            try
            {
                while (true)
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync();
                    using NetworkStream stream = client.GetStream();
                    var request = new List<byte>();
                    byte[] chunk = new byte[4096];
                    string? method = null;
                    while (method is null)
                    {
                        int read = await stream.ReadAsync(chunk);
                        if (read == 0)
                        {
                            break;
                        }

                        request.AddRange(chunk.AsSpan(0, read));
                        method = MethodOf(request.ToArray());
                    }

                    if (method is not null)
                    {
                        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { jsonrpc = "2.0", id = "0", result = answer(method) });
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

        /// <summary>Returns the method once the whole JSON body has arrived.</summary>
        private static string? MethodOf(byte[] request)
        {
            int end = request.AsSpan().IndexOf("\r\n\r\n"u8);
            if (end < 0)
            {
                return null;
            }

            try
            {
                using JsonDocument body = JsonDocument.Parse(request.AsMemory(end + 4));
                return body.RootElement.GetProperty("method").GetString();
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

        Task closed = vm.DisposeAsync().AsTask(); // a lock ends the restart where it waits
        scan.SetResult();
        Run(Task.WhenAll(closed, restart, refresh));
        Expect(restarting && refused,
            "Node switch during a restart ok: it is refused until the wallet has started again.",
            $"Node switch during a restart: restarting={restarting}, refused={refused} ({secrets.DaemonAddress}, '{said}')");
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
