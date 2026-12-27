using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xrypt.App.ViewModels;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;

namespace Xrypt.ScreenChecks;

/// <summary>Checks that Receive shows an address of the selected account, also after a restart of the wallet and when a new
/// address arrives late, and that confirmations and address names follow the wallet in rows that stay where they are.</summary>
internal static partial class Program
{
    private static void CheckReceiveAndHeight(string outDir)
    {
        RunCheck(nameof(CheckRestartKeepsTheAddressShown), CheckRestartKeepsTheAddressShown);
        RunCheck(nameof(CheckLateAddressStaysInItsAccount), CheckLateAddressStaysInItsAccount);
        RunCheck(nameof(CheckConfirmationsFollowInPlace), () => CheckConfirmationsFollowInPlace(outDir));
    }

    /// <summary>A start of the wallet shows the main address where none is shown. A restart leaves the address on screen, so an
    /// account or a subaddress the user chose keeps its QR code. Another account never gets the main address.</summary>
    private static void CheckRestartKeepsTheAddressShown()
    {
        var failed = new List<string>();
        string main = SampleAddress('5', 7), studio = SampleAddress('7', 61);

        WalletViewModel Started(int account, string shown)
        {
            WalletViewModel vm = Wallet();
            vm.Accounts.Add(new AccountChoice(1, "Studio"));
            vm.RefreshGateForCheck.Wait(); // no refresh fills the field meanwhile
            if (account == 1)
            {
                vm.SelectedAccount = vm.Accounts[1];
                vm.Addresses.Add(new AddressRow(1, 0, studio, "", used: false));
            }

            vm.ReceiveAddress = shown;
            return vm;
        }

        string label = SampleAddress('7', 8);
        (string Name, int Account, string Shown, string Expected)[] cases =
        [
            ("the main address", 0, main, main),
            ("a subaddress the user chose", 0, label, label),
            ("nothing in the first account", 0, "", main),
            ("the address of another account", 1, studio, studio),
            ("nothing in another account", 1, "", ""),
        ];
        foreach ((string name, int account, string shown, string expected) in cases)
        {
            WalletViewModel vm = Started(account, shown);
            string copied = string.Empty;
            vm.CopyRequested += (text, _) => copied = text;
            bool open = vm.AcceptOpenedAddress(main);
            vm.CopyAddressCommand.Execute(null);
            string marked = vm.Addresses.SingleOrDefault(r => r.IsShown)?.Address ?? "";
            if (!open || vm.ReceiveAddress != expected || copied != expected || (expected.Length > 0 && !vm.ReceiveUri.Contains(expected, StringComparison.Ordinal))
                || marked != expected)
            {
                failed.Add($"with {name} shown: open={open}, Receive shows '{vm.ReceiveAddress}', copies '{copied}', marks '{marked}', expected '{expected}'");
            }
        }

        // One that opens to another address publishes nothing; and where none was recorded, no address of the wallet before stays.
        WalletViewModel recorded = Started(0, label);
        recorded.Profile.Profile.Wallets[0].Address = main;
        if (recorded.AcceptOpenedAddress(SampleAddress('5', 62)) || !recorded.StartupFailed || recorded.PrimaryAddress != main || recorded.ReceiveAddress != label)
        {
            failed.Add($"another wallet than the recorded one: failed={recorded.StartupFailed}, main '{recorded.PrimaryAddress}', Receive '{recorded.ReceiveAddress}'");
        }

        WalletViewModel other = Started(0, label);
        other.Profile.Profile.Wallets[0].Address = string.Empty;
        if (!other.AcceptOpenedAddress(SampleAddress('5', 62)) || other.ReceiveAddress != SampleAddress('5', 62))
        {
            failed.Add($"another wallet with none recorded: Receive still shows '{other.ReceiveAddress}'");
        }

        // With a second account selected, its address comes from the wallet that opened too.
        WalletViewModel otherStudio = Started(1, studio);
        otherStudio.Profile.Profile.Wallets[0].Address = string.Empty;
        if (!otherStudio.AcceptOpenedAddress(SampleAddress('5', 62)) || otherStudio.ReceiveAddress.Length > 0 || otherStudio.Addresses.Count > 0)
        {
            failed.Add($"another wallet with the second account selected: Receive shows '{otherStudio.ReceiveAddress}', {otherStudio.Addresses.Count} addresses listed");
        }

        Expect(failed.Count == 0, "Receive after a restart ok: the address on screen stays, and the main address fills the field only where it belongs.",
            "Receive after a restart: " + string.Join("; ", failed));
    }

    /// <summary>A new address that arrives once another account is selected is recorded for its own account, with the same notice
    /// when the vault could not be written, and Receive goes on showing an address of the account on screen.</summary>
    private static void CheckLateAddressStaysInItsAccount()
    {
        var failed = new List<string>();
        string main = SampleAddress('5', 7), studio = SampleAddress('7', 61), made = SampleAddress('7', 63);
        foreach ((bool leaves, string? error) in new[] { (true, null), (true, "The vault is full."), (false, (string?)null) })
        {
            using var backend = new WalletRpcStandIn((method, asked) => method switch
            {
                "create_address" => new { address = made, address_index = 1 },
                "get_address" when asked.GetProperty("account_index").GetUInt32() == 1 => new
                {
                    address = studio,
                    addresses = new[] { new { address = studio, address_index = 0, used = false }, new { address = made, address_index = 1, used = false } },
                },
                "get_address" => new { address = main, addresses = new[] { new { address = main, address_index = 0, used = true } } },
                _ => new { },
            });
            WalletViewModel vm = Wallet();
            WalletCredentials secrets = vm.Profile.Profile.Wallets[0];
            var service = new MoneroWalletService("unused");
            service.AttachRpcForTesting(new MoneroRpcClient(backend.Endpoint));
            vm.UseBackendForCheck(service);
            vm.RefreshGateForCheck.Wait(); // only the new address reads from the backend
            vm.Accounts.Add(new AccountChoice(1, "Studio"));
            vm.SelectedAccount = vm.Accounts[1];
            vm.Addresses.Add(new AddressRow(1, 0, studio, "", used: false));
            vm.ReceiveAddress = studio;
            var toasts = new List<string>();
            vm.ToastRequested += (text, _) => toasts.Add(text);

            var saving = new TaskCompletionSource();
            var saved = new TaskCompletionSource<string?>();
            vm.SaveForCheck = () =>
            {
                saving.TrySetResult();
                return saved.Task;
            };
            vm.NewAddressLabel = "Print fair";
            Task making = vm.NewAddressCommand.ExecuteAsync(null);
            Run(saving.Task); // the vault is being written
            if (leaves)
            {
                vm.SelectedAccount = vm.Accounts[0];
            }

            saved.SetResult(error);
            Run(making);
            string expected = leaves ? main : made;
            bool kept = secrets.SubaddressCounts.GetValueOrDefault(1u) == 2 && secrets.Labels.GetValueOrDefault("1/1") == "Print fair";
            bool said = error is null ? vm.ReceiveNotice.Length == 0 : vm.ReceiveNotice.Contains(error, StringComparison.Ordinal);
            if (vm.ReceiveAddress != expected || vm.Addresses.SingleOrDefault(r => r.IsShown)?.Address != expected || !kept || !said || toasts.Count != (leaves ? 0 : 1))
            {
                failed.Add($"account changed={leaves}, save '{error}': Receive shows '{vm.ReceiveAddress}', expected '{expected}', recorded={kept}, "
                           + $"notice '{vm.ReceiveNotice}', toasts [{string.Join(" | ", toasts)}]");
            }

            Run(service.DisposeAsync().AsTask());
        }

        Expect(failed.Count == 0, "Late new address ok: it is recorded for its account, and Receive keeps an address of the account on screen.",
            "Late new address: " + string.Join("; ", failed));
    }

    /// <summary>A new height changes the confirmations on Coins, in Pick coins and in the open details of History, and a renamed
    /// address its name on Coins and in Pick coins. The rows stay the same ones, so the lists keep their place, the open row
    /// stays open and a ticked coin stays ticked.</summary>
    private static void CheckConfirmationsFollowInPlace(string outDir)
    {
        var failed = new List<string>();
        WalletViewModel vm = Wallet();
        vm.SaveForCheck = () => Task.FromResult<string?>(null);
        const ulong Block = 1_711_902;
        vm.SetCoins(Enumerable.Range(0, 60).Select(i => new OwnedOutput
        {
            Amount = 1_000_000_000_000, KeyImage = SampleKeyImage(100 + i), TxHash = SampleTxId(100 + i), BlockHeight = Block, Unlocked = true,
            SubaddrIndex = new SubaddressIndex { Major = 0, Minor = (uint)(i % 3) },
        }).ToList());
        vm.ToggleChooseCoinsCommand.Execute(null);
        vm.CoinChoices[2].IsChosen = true;
        CoinRow[] coins = vm.Coins.ToArray();
        CoinChoice[] choices = vm.CoinChoices.ToArray();

        void Follows(string when, string confirmations, string market)
        {
            if (!vm.Coins.SequenceEqual(coins) || !vm.CoinChoices.SequenceEqual(choices) || !choices[2].IsChosen || vm.ChosenCoinsForCheck.Count != 1)
            {
                failed.Add($"{when}: a list of coins was built again, or lost its tick");
            }

            if (coins.Any(c => c.Age != confirmations) || choices.Any(c => c.Age != confirmations)
                || coins[2].ReceivedAt != market || choices[2].ReceivedAt != market || !choices[2].AccessibleName.StartsWith(market, StringComparison.Ordinal))
            {
                failed.Add($"{when}: a coin says '{coins[2].Age}' and '{coins[2].ReceivedAt}', the pick '{choices[2].AccessibleName}'; expected '{confirmations}' and '{market}'");
            }
        }

        Window window = ShowWallet(vm);
        try
        {
            // Coins, scrolled down
            SelectTab(window, 5);
            Pump(200);
            ItemsControl list = FindIn<ItemsControl>(window, "Coins.List")!;
            ScrollViewer viewer = list.GetVisualDescendants().OfType<ScrollViewer>().First();
            viewer.Offset = new Vector(0, 900);
            Pump(100);
            double place = viewer.Offset.Y;
            string[] Shown(Visual root) => root.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text ?? "").ToArray();

            vm.Height += 40;
            Pump(100);
            Follows("a new height", "542 confirmations", "Arrived at Market stall");
            if (place <= 0 || viewer.Offset.Y != place || !Shown(list).Contains("542 confirmations") || Shown(list).Contains("502 confirmations"))
            {
                failed.Add($"Coins after a new height: at {viewer.Offset.Y} of {place}, on screen [{string.Join(", ", Shown(list).Where(t => t.Contains("confirmation", StringComparison.Ordinal)).Distinct())}]");
            }

            AddressRow row = vm.Addresses[2];
            vm.EditLabelCommand.Execute(row);
            row.LabelDraft = "Exchange";
            Run(vm.SaveLabelCommand.ExecuteAsync(row));
            Pump(100);
            Follows("a new name", "542 confirmations", "Arrived at Exchange");
            if (viewer.Offset.Y != place || !Shown(list).Contains("Arrived at Exchange") || Shown(list).Contains("Arrived at Market stall"))
            {
                failed.Add("Coins on screen keeps the old name of a renamed address, or lost its place");
            }

            SaveFrame(window, outDir, "coins-after-a-new-height");

            // Pick coins
            SelectTab(window, 1);
            Pump(200);
            vm.Height++;
            Pump(100);
            Follows("the next height", "543 confirmations", "Arrived at Exchange");
            CheckBox box = CoinBoxes(window)[2];
            if (box.IsChecked != true || !Shown(box).Contains("543 confirmations") || !Shown(box).Contains("Arrived at Exchange")
                || AutomationProperties.GetName(box)?.StartsWith("Arrived at Exchange", StringComparison.Ordinal) != true)
            {
                failed.Add($"Pick coins on screen: ticked={box.IsChecked}, [{string.Join(", ", Shown(box))}], named '{AutomationProperties.GetName(box)}'");
            }

            // History: rows that wait, confirm and are settled, with a settled one open
            SelectTab(window, 2);
            HistoryRow[] rows = vm.History.ToArray();
            HistoryRow open = rows.Single(r => r.Entry.Height == Block);
            vm.ToggleRowCommand.Execute(open);
            Pump(300);
            vm.Height++;
            Pump(100);
            string says = "544 confirmations · block 1,711,902";
            string[] details = Shown(FindIn<ItemsControl>(window, "History.List")!);
            if (!vm.History.SequenceEqual(rows) || !open.IsExpanded || open.ConfirmationsText != says || !details.Contains(says))
            {
                failed.Add($"History after a new height: same rows={vm.History.SequenceEqual(rows)}, open={open.IsExpanded}, details say '{open.ConfirmationsText}', on screen={details.Contains(says)}");
            }

            // A wallet that starts again scans from its restore height: what it has not reached keeps what it says
            ulong reached = vm.Height;
            string[] Says() => [.. rows.Select(r => r.Subtitle + r.ConfirmationsText + r.StatusTip), .. coins.Select(c => c.Age)];
            string[] earlier = Says();
            vm.Height = 1;
            if (!Says().SequenceEqual(earlier))
            {
                failed.Add($"a wallet that scans again: '{open.ConfirmationsText}', a coin '{coins[2].Age}'");
            }

            vm.Height = reached;

            // The mining payout of block 1,712,371 goes from waiting to settled in its row
            HistoryRow mined = rows.Single(r => r.Entry.Type == "block");
            vm.Height = 1_712_430;
            Pump(100);
            string[] before = [mined.Detail, mined.Subtitle, mined.StatusTip];
            bool confirming = mined.IsConfirming && before.All(t => t.Contains("59/60 confirmations", StringComparison.Ordinal)) && Shown(window).Contains(mined.Detail);
            vm.Height++;
            Pump(100);
            bool settled = mined.IsUnlocked && mined.StatusTip == "Confirmed" && !mined.Detail.Contains("confirmations", StringComparison.Ordinal)
                           && mined.Subtitle.Contains("block 1,712,371", StringComparison.Ordinal) && Shown(window).Contains(mined.Detail) && !Shown(window).Contains(before[0]);
            if (!confirming || !settled || !vm.History.SequenceEqual(rows))
            {
                failed.Add($"a row that settles: confirming={confirming} [{string.Join("; ", before)}], settled={settled} [{mined.Detail}; {mined.Subtitle}; {mined.StatusTip}]");
            }

            // A renamed account shows in the arrival names of History, which no new height builds again
            vm.Accounts.Add(new AccountChoice(1, "Studio"));
            vm.AccountRenameText = "Household";
            Run(vm.RenameAccountCommand.ExecuteAsync(null));
            string arrived = vm.History.Single(r => r.Entry.Height == Block).ReceivedAt;
            if (!arrived.EndsWith(" of Household", StringComparison.Ordinal))
            {
                failed.Add($"History after an account was renamed: '{arrived}'");
            }
        }
        finally
        {
            window.Close();
        }

        Expect(failed.Count == 0, "Confirmations ok: Coins, Pick coins and the details in History follow the height, and coins the name of their address, in the same rows.",
            "Confirmations: " + string.Join("; ", failed));
    }
}
