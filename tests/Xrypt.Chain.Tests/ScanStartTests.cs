using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises a raised restore height against a real monero-wallet-rpc on the private regtest chain: the spendable balance
/// is the same after a restart, coins at addresses that another copy of the wallet issued included, it can still be
/// spent, and the first height brings the whole history back. Regtest only. The limits of the program (720 and 10,000
/// blocks) apply when the chain is longer than 10,000 blocks; a fresh chain uses small ones. It runs alone, because the
/// answer depends on the height of the chain and the other tests mine on the same one.
/// </summary>
[Collection(nameof(OwnChainHeight))]
public sealed class ScanStartTests
{
    private readonly ITestOutputHelper _out;

    public ScanStartTests(ITestOutputHelper output) => _out = output;

    /// <summary>Puts the wallet through the vault and starts a new backend for it, as a lock and an unlock do.</summary>
    private static async Task<(MoneroWalletService Service, WalletCredentials Wallet)> ReopenAsync(WalletCredentials wallet)
    {
        WalletCredentials stored = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0];
        MoneroWalletService service = IntegrationEnv.NewService();
        await service.OpenAsync(stored);
        await service.ApplyFrozenAsync(stored.FrozenKeyImages);
        await service.RefreshAsync();
        await service.ApplyFrozenAsync(stored.FrozenKeyImages);
        return (service, stored);
    }

    /// <summary>Lists the coins of every account. Which ones are still locked goes to the output only, because other tests
    /// mine on the same chain and unlock them meanwhile.</summary>
    private async Task<string[]> CoinsAsync(MoneroWalletService service)
    {
        var all = new List<string>();
        foreach (AccountInfo account in (await service.GetAccountsAsync()).Accounts)
        {
            IReadOnlyList<OwnedOutput> coins = await service.GetCoinsAsync(account.AccountIndex);
            all.AddRange(coins.Select(c => $"{account.AccountIndex}/{c.SubaddrIndex.Minor} {c.Amount} {c.KeyImage} frozen={c.Frozen}"));
            _out.WriteLine($"account {account.AccountIndex}, locked: {string.Join(", ", coins.Where(c => !c.Unlocked).Select(c => c.Amount))}");
        }

        return all.Order(StringComparer.Ordinal).ToArray();
    }

    private static async Task PayAsync(MoneroWalletService from, string address, decimal xmr)
    {
        await from.RefreshAsync();
        TransferResult tx = await from.PrepareSendAsync([(address, xmr)], 0, 1);
        await from.RelaySendAsync(tx.TxMetadata);
    }

    /// <summary>The scan of an opened wallet waits until its addresses are there, both after a restore and with kept files,
    /// which can be older than the address counts. A scan that starts first passes over a payment to an address more than
    /// 200 past the last one it knows.</summary>
    [Fact]
    public async Task TheScanWaitsForTheAddressesOfTheWallet()
    {
        if (!IntegrationEnv.Configured)
        {
            _out.WriteLine(IntegrationEnv.SkipReason);
            return;
        }

        var calls = new List<string>();
        WalletFiles files;
        WalletCredentials wallet;
        await using (var first = new MoneroWalletService(IntegrationEnv.WalletRpc!, IntegrationEnv.Options with { CalledForTesting = Note }))
        {
            (string seed, ulong height) = await first.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            wallet = MoneroIntegrationTests.Secrets(seed, height);
            await first.OpenAsync(wallet); // no address was made, so nothing has to wait
            Assert.DoesNotContain("auto_refresh", Taken());
            files = await first.TakeFilesAsync() ?? throw new InvalidOperationException("The wallet gave no files.");
        }

        wallet.SubaddressCounts = new() { [0] = 230, [1] = 2 };
        using var broken = new WalletFiles([1, 2, 3], [4, 5, 6], files.Address); // do not open, so the wallet is restored
        foreach (WalletFiles? kept in new[] { null, files, broken })
        {
            _ = Taken();
            await using var service = new MoneroWalletService(IntegrationEnv.WalletRpc!, IntegrationEnv.Options with { CalledForTesting = Note });
            await service.OpenAsync(wallet, kept);
            Assert.Equal(kept == files, service.Resumed);
            string[] made = Taken();
            _out.WriteLine(string.Join(' ', made));
            int opened = Array.IndexOf(made, kept is null ? "restore_deterministic_wallet" : "open_wallet");
            Assert.Equal(kept == broken ? 3 : 2, made.Count(m => m == "auto_refresh"));
            Assert.Equal("auto_refresh", made[Math.Max(opened, Array.IndexOf(made, "restore_deterministic_wallet")) - 1]); // held in the wallet that is used
            Assert.InRange(Array.IndexOf(made, "auto_refresh"), 0, opened - 1);
            Assert.True(Array.LastIndexOf(made, "auto_refresh") > Array.LastIndexOf(made, "create_address"));
            Assert.InRange(Array.LastIndexOf(made, "create_address"), opened + 1, made.Length);
            Assert.DoesNotContain("refresh", made);
        }

        files.Dispose();

        void Note(string method)
        {
            lock (calls)
            {
                calls.Add(method);
            }
        }

        string[] Taken()
        {
            lock (calls)
            {
                string[] taken = [.. calls];
                calls.Clear();
                return taken;
            }
        }
    }

    [Fact]
    public async Task RaisedHeightKeepsBalanceAndFirstHeightRestoresHistory()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            _out.WriteLine("SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks).");
            return;
        }

        ulong tip = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        bool full = tip > RestoreHeights.MinimumGain;
        ulong margin = full ? RestoreHeights.SafetyMargin : 15;
        ulong gain = full ? RestoreHeights.MinimumGain : 10;

        await using MoneroWalletService payer = IntegrationEnv.NewService();
        (string payerSeed, ulong payerHeight) = await payer.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        await payer.OpenAsync(MoneroIntegrationTests.Secrets(payerSeed, payerHeight));
        string payerAddress = await payer.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(payerAddress, 75); // coinbase outputs unlock after 60 blocks

        (string seed, _) = await payer.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials wallet = MoneroIntegrationTests.Secrets(seed, 0);

        // Another copy of the same wallet issues addresses this one never recorded.
        string main, far, farther, second;
        await using (MoneroWalletService elsewhere = IntegrationEnv.NewService())
        {
            WalletCredentials copy = MoneroIntegrationTests.Secrets(seed, 0);
            copy.SubaddressCounts = new() { [0] = 341, [1] = 2 };
            await elsewhere.OpenAsync(copy);
            IReadOnlyList<AddressInfo> issued = await elsewhere.GetAddressesAsync(0);
            (main, far, farther) = (issued[0].Address, issued[150].Address, issued[340].Address);
            second = (await elsewhere.GetAddressesAsync(1))[1].Address;
        }

        // Early history: a payment to a far address, spent whole.
        await PayAsync(payer, far, 3m);
        await IntegrationEnv.MineAsync(payerAddress, 12);
        (MoneroWalletService holder, wallet) = await ReopenAsync(wallet);
        SweepAllResult sweep = await holder.PrepareSweepAllAsync(payerAddress, 0, 1);
        foreach (string metadata in sweep.TxMetadataList)
        {
            await holder.RelaySendAsync(metadata);
        }

        await holder.RefreshAsync();
        WalletScan unconfirmed = await holder.ReadScanAsync();
        _out.WriteLine($"payment still in the pool: {unconfirmed.HasUnconfirmedSend}"); // unless another test just mined it
        Assert.Equal(ScanStartKind.RecentSend, await SuggestAsync(unconfirmed, 0));
        await IntegrationEnv.MineAsync(payerAddress, (int)margin + 30);

        // What the wallet holds: a coin 340 addresses out, one in another account, a frozen one and a locked one.
        await PayAsync(payer, farther, 1m);
        await IntegrationEnv.MineAsync(payerAddress, 12);
        await PayAsync(payer, second, 2m);
        await IntegrationEnv.MineAsync(payerAddress, 12);
        await PayAsync(payer, main, 4m);
        await IntegrationEnv.MineAsync(payerAddress, 12);
        await holder.RefreshAsync();
        string frozen = (await holder.GetCoinsAsync(0)).Single(c => c.Amount == MoneroRpcClient.XmrToAtomic(4m)).KeyImage;
        wallet.FrozenKeyImages.Add(frozen);
        await holder.SetFrozenAsync(frozen, true);
        await PayAsync(payer, main, 5m);
        await IntegrationEnv.MineAsync(payerAddress, 3 + (full ? 0 : (int)margin - 12));
        await holder.RefreshAsync();

        WalletScan scan = await holder.ReadScanAsync();
        string[] coins = await CoinsAsync(holder);
        Assert.True(scan.IsConsistent);
        Assert.Equal(4, coins.Length);
        Assert.Equal((341u, 2u), (scan.AddressCounts[0], scan.AddressCounts[1]));
        ScanStart start = RestoreHeights.ForUnspent(scan, wallet.RestoreHeight, await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null),
            wallet.Network, DateTimeOffset.UtcNow, margin, gain);
        _out.WriteLine($"full limits={full}, coins at {string.Join(", ", scan.UnspentHeights.Order())}, history at {string.Join(", ", scan.HistoryHeights.Order())}, suggested {start}");
        Assert.Equal(new ScanStart(ScanStartKind.Suggested, scan.UnspentHeights.Min() - margin), start);
        Assert.Equal(2, scan.HistoryHeights.Count(h => h < start.Height)); // the early payment in and out
        await holder.DisposeAsync();

        // Without the addresses, the raised scan would not find the coin 340 addresses out: this is why a raise records them.
        wallet.MoveRestoreHeight(start.Height);
        (MoneroWalletService blind, _) = await ReopenAsync(wallet);
        Assert.Equal(coins.Length - 1, (await CoinsAsync(blind)).Length);
        await blind.DisposeAsync();

        wallet.SubaddressCounts = new(scan.AddressCounts);
        (holder, wallet) = await ReopenAsync(wallet);
        Assert.Equal(coins, await CoinsAsync(holder));
        Assert.Equal(4, (await holder.ReadScanAsync()).HistoryHeights.Count);

        // It can still spend, and the vault leaves the frozen coin out.
        await IntegrationEnv.MineAsync(payerAddress, 12);
        await holder.RefreshAsync();
        await PayAsync(holder, payerAddress, 5.5m);
        await IntegrationEnv.MineAsync(payerAddress, 2);
        await holder.RefreshAsync();
        Assert.Contains(await CoinsAsync(holder), c => c.Contains(frozen + " frozen=True", StringComparison.Ordinal));
        Assert.Equal(ScanStartKind.RecentSend, await SuggestAsync(await holder.ReadScanAsync(), 0));
        string[] after = await CoinsAsync(holder);
        await holder.DisposeAsync();

        // Back to the first height: the same coins and the whole history.
        Assert.Equal(0UL, wallet.LowestRestoreHeight);
        wallet.MoveRestoreHeight(wallet.LowestRestoreHeight);
        (holder, _) = await ReopenAsync(wallet);
        Assert.Equal(after, await CoinsAsync(holder));
        Assert.Equal(7, (await holder.ReadScanAsync()).HistoryHeights.Count); // 5 in, 2 out
        await holder.DisposeAsync();

        async Task<ScanStartKind> SuggestAsync(WalletScan read, ulong current) =>
            RestoreHeights.ForUnspent(read, current, await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null), wallet.Network, DateTimeOffset.UtcNow, margin, gain).Kind;
    }
}

/// <summary>The tests that no other test may mine beside.</summary>
[CollectionDefinition(nameof(OwnChainHeight), DisableParallelization = true)]
public sealed class OwnChainHeight;
