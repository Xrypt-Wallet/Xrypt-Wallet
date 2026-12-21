using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises coin control against the real monero-wallet-rpc on a private regtest chain: listing a wallet's coins,
/// freezing one so that no transaction (Send max included) spends it, and freezing it again after a lock, when the
/// backend restored from the seed has no record of the freeze.
/// </summary>
public sealed class CoinControlTests
{
    private readonly ITestOutputHelper _out;

    public CoinControlTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public async Task FrozenCoinIsSkippedAndRefrozenAfterLock()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            _out.WriteLine("SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks).");
            return;
        }

        await using MoneroWalletService payer = IntegrationEnv.NewService();
        await using MoneroWalletService holder = IntegrationEnv.NewService();
        (string m1, ulong h1) = await payer.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        (string m2, ulong h2) = await holder.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials a = MoneroIntegrationTests.Secrets(m1, h1);
        WalletCredentials b = MoneroIntegrationTests.Secrets(m2, h2);

        await payer.OpenAsync(a);
        string payerAddress = await payer.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(payerAddress, 75); // coinbase outputs unlock after 60 blocks
        await EventuallyAsync(async () =>
        {
            await payer.RefreshAsync();
            return (await payer.GetBalanceAsync()).unlocked > 10m;
        }, "the payer's mined coins to unlock");

        // Two payments in two transactions give coins of 1 and 2 XMR.
        await holder.OpenAsync(b);
        string holderAddress = await holder.GetPrimaryAddressAsync();
        foreach (decimal amount in new[] { 1m, 2m })
        {
            TransferResult tx = await payer.PrepareSendAsync([(holderAddress, amount)], 0, 1);
            await payer.RelaySendAsync(tx.TxMetadata);
            await IntegrationEnv.MineAsync(payerAddress, 1);
            await payer.RefreshAsync();
        }

        await IntegrationEnv.MineAsync(payerAddress, 12); // received outputs unlock after 10 blocks
        await EventuallyAsync(async () =>
        {
            await holder.RefreshAsync();
            return (await holder.GetBalanceAsync()).unlocked == 3m;
        }, "both coins to arrive and unlock");

        IReadOnlyList<OwnedOutput> coins = await holder.GetCoinsAsync(0);
        Assert.Equal(new ulong[] { 2_000_000_000_000, 1_000_000_000_000 }, coins.Select(c => c.Amount));
        Assert.All(coins, c => Assert.Matches("^[0-9a-f]{64}$", c.KeyImage));
        Assert.All(coins, c => Assert.True(c.Unlocked && !c.Frozen && c.BlockHeight > 0));
        string big = coins[0].KeyImage;

        await holder.SetFrozenAsync(big, frozen: true);
        Assert.True((await holder.GetCoinsAsync(0)).Single(c => c.KeyImage == big).Frozen);
        (decimal balance, decimal unlocked) = await holder.GetBalanceAsync();
        _out.WriteLine($"with 2 XMR frozen: balance {balance}, unlocked {unlocked}");

        // An amount above the unfrozen coin is refused, because wallet-rpc may not use the frozen one.
        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => holder.PrepareSendAsync([(payerAddress, 1.5m)], 0, 1));

        // Send max sweeps the 1 XMR coin alone.
        SweepAllResult sweep = await holder.PrepareSweepAllAsync(payerAddress, 0, 1);
        decimal swept = MoneroRpcClient.AtomicToXmr((ulong)sweep.AmountList.Sum(x => (decimal)x));
        _out.WriteLine($"sweep with the 2 XMR coin frozen: {swept} XMR");
        Assert.InRange(swept, 0.9m, 1m);

        // After a lock the backend restored from the seed has no freeze until the vault list is applied again.
        await holder.CloseAsync();
        await holder.OpenAsync(b);
        await EventuallyAsync(async () =>
        {
            await holder.RefreshAsync();
            return (await holder.GetCoinsAsync(0)).Count == 2;
        }, "the restored wallet to find its coins again");
        Assert.False((await holder.GetCoinsAsync(0)).Single(c => c.KeyImage == big).Frozen);
        Assert.Equal(1, await holder.ApplyFrozenAsync([big, new string('e', 64)])); // an unknown coin is skipped without an error
        Assert.True((await holder.GetCoinsAsync(0)).Single(c => c.KeyImage == big).Frozen);
        Assert.InRange(MoneroRpcClient.AtomicToXmr((ulong)(await holder.PrepareSweepAllAsync(payerAddress, 0, 1)).AmountList.Sum(x => (decimal)x)), 0.9m, 1m);

        // Once thawed, the coin can be spent again.
        await holder.SetFrozenAsync(big, frozen: false);
        TransferResult spend = await holder.PrepareSendAsync([(payerAddress, 1.5m)], 0, 1);
        Assert.True(spend.Fee > 0);
    }

    /// <summary>
    /// Checks that Send max empties the whole account rather than a single subaddress: with coins at the main address
    /// and at a subaddress, the sweep takes both and leaves nothing.
    /// </summary>
    [Fact]
    public async Task SweepEmptiesEverySubaddress()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            _out.WriteLine("SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks).");
            return;
        }

        await using MoneroWalletService payer = IntegrationEnv.NewService();
        await using MoneroWalletService holder = IntegrationEnv.NewService();
        (string m1, ulong h1) = await payer.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        (string m2, ulong h2) = await holder.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials a = MoneroIntegrationTests.Secrets(m1, h1);
        WalletCredentials b = MoneroIntegrationTests.Secrets(m2, h2);

        await payer.OpenAsync(a);
        string payerAddress = await payer.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(payerAddress, 75); // coinbase outputs unlock after 60 blocks
        await EventuallyAsync(async () =>
        {
            await payer.RefreshAsync();
            return (await payer.GetBalanceAsync()).unlocked > 10m;
        }, "the payer's mined coins to unlock");

        // One payment goes to the holder's main address and to a subaddress of the same account.
        await holder.OpenAsync(b);
        string holderAddress = await holder.GetPrimaryAddressAsync();
        (uint subIndex, string holderSub) = await holder.NewSubaddressAsync(0, string.Empty);
        Assert.Equal(1u, subIndex);
        TransferResult tx = await payer.PrepareSendAsync([(holderAddress, 1m), (holderSub, 2m)], 0, 1);
        await payer.RelaySendAsync(tx.TxMetadata);

        await IntegrationEnv.MineAsync(payerAddress, 12); // received outputs unlock after 10 blocks
        await EventuallyAsync(async () =>
        {
            await holder.RefreshAsync();
            return (await holder.GetBalanceAsync()).unlocked == 3m;
        }, "both coins to arrive and unlock");

        IReadOnlyList<OwnedOutput> coins = await holder.GetCoinsAsync(0);
        Assert.Equal(new uint[] { 0, 1 }, coins.Select(c => c.SubaddrIndex.Minor).Order());
        Assert.All(coins, c => Assert.True(c.Unlocked));

        SweepAllResult sweep = await holder.PrepareSweepAllAsync(payerAddress, 0, 1);
        ulong swept = 0, fees = 0;
        for (int i = 0; i < sweep.TxMetadataList.Count; i++)
        {
            await holder.RelaySendAsync(sweep.TxMetadataList[i]);
            swept += sweep.AmountList[i];
            fees += sweep.FeeList[i];
        }

        _out.WriteLine($"swept {MoneroRpcClient.AtomicToXmr(swept)} XMR in {sweep.TxMetadataList.Count} transaction(s)");
        Assert.Equal(MoneroRpcClient.XmrToAtomic(3m), swept + fees);

        await IntegrationEnv.MineAsync(payerAddress, 2);
        await holder.RefreshAsync();
        Assert.Equal(0m, (await holder.GetBalanceAsync()).balance);
    }

    /// <summary>
    /// Checks the frozen flags that wallet-rpc stores in kept files. A coin frozen before a lock and thawed afterwards,
    /// with no further lock to record that (the program ended), returns frozen in the files the next unlock resumes
    /// from; since the vault no longer lists it, it is thawed, while a coin the vault lists stays frozen.
    /// </summary>
    [Fact]
    public async Task CoinUnfrozenSinceKeptFilesIsThawedOnOpen()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            _out.WriteLine("SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks).");
            return;
        }

        WalletCredentials wallet;
        string address;
        await using (MoneroWalletService gen = IntegrationEnv.NewService())
        {
            (string seed, ulong height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            wallet = MoneroIntegrationTests.Secrets(seed, height);
            address = await gen.ValidateSeedOpensAsync(wallet);
        }

        await IntegrationEnv.MineAsync(address, 3);
        WalletFiles? files;
        string unfrozen;
        string kept;
        await using (MoneroWalletService first = IntegrationEnv.NewService())
        {
            await first.OpenAsync(wallet);
            await EventuallyAsync(async () =>
            {
                await first.RefreshAsync();
                return (await first.GetCoinsAsync(0)).Count >= 3;
            }, "the mined coins to be found");
            IReadOnlyList<OwnedOutput> coins = await first.GetCoinsAsync(0);
            unfrozen = coins[0].KeyImage;
            kept = coins[1].KeyImage;
            await first.SetFrozenAsync(unfrozen, frozen: true);
            await first.SetFrozenAsync(kept, frozen: true);
            files = await first.TakeFilesAsync(); // at the lock both coins are frozen in the kept files
        }

        Assert.NotNull(files);
        using (files)
        {
            // The next session thawed one (the vault now lists only the other) and ended without a lock.
            await using MoneroWalletService second = IntegrationEnv.NewService();
            await second.OpenAsync(wallet, files);
            Assert.True(second.Resumed);
            IReadOnlyList<OwnedOutput> coins = await second.GetCoinsAsync(0);
            Assert.True(coins.Single(c => c.KeyImage == unfrozen).Frozen, "the kept files hold wallet-rpc's frozen flag");

            string[] listed = [kept];
            Assert.Equal(1, await second.ThawUnlistedAsync(coins, listed));
            Assert.False(coins.Single(c => c.KeyImage == unfrozen).Frozen);

            IReadOnlyList<OwnedOutput> after = await second.GetCoinsAsync(0);
            Assert.False(after.Single(c => c.KeyImage == unfrozen).Frozen);
            Assert.True(after.Single(c => c.KeyImage == kept).Frozen);
            Assert.Equal(0, await second.ThawUnlistedAsync(after, listed));

            // A coin frozen in this session is never mistaken for one the files froze, listed yet or not.
            await second.SetFrozenAsync(unfrozen, frozen: true);
            Assert.Equal(0, await second.ThawUnlistedAsync(await second.GetCoinsAsync(0), listed));
        }
    }

    /// <summary>
    /// Checks a payment from chosen coins against the real wallet-rpc. The other coins are frozen only for the build,
    /// wallet-rpc reports the spent key images (also for do_not_relay) and they belong to the chosen coin, an amount the
    /// chosen coin cannot cover is refused with the others kept out, Send max from two chosen coins sweeps exactly those,
    /// and a lock that takes the files while coins are held back leaves freezes the next reconcile thaws.
    /// </summary>
    [Fact]
    public async Task ChosenCoinPaymentSpendsAndReportsOnlyThem()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            _out.WriteLine("SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks).");
            return;
        }

        await using MoneroWalletService payer = IntegrationEnv.NewService();
        await using MoneroWalletService holder = IntegrationEnv.NewService();
        (string m1, ulong h1) = await payer.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        (string m2, ulong h2) = await holder.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials a = MoneroIntegrationTests.Secrets(m1, h1);
        WalletCredentials b = MoneroIntegrationTests.Secrets(m2, h2);

        await payer.OpenAsync(a);
        string payerAddress = await payer.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(payerAddress, 75);
        await EventuallyAsync(async () =>
        {
            await payer.RefreshAsync();
            return (await payer.GetBalanceAsync()).unlocked > 10m;
        }, "the payer's mined coins to unlock");

        // Three transactions create coins of 1, 2 and 3 XMR at the main address and at subaddresses 1 and 2.
        await holder.OpenAsync(b);
        string holderMain = await holder.GetPrimaryAddressAsync();
        (_, string holderSub1) = await holder.NewSubaddressAsync(0, string.Empty);
        (_, string holderSub2) = await holder.NewSubaddressAsync(0, string.Empty);
        foreach ((string to, decimal amount) in new[] { (holderMain, 1m), (holderSub1, 2m), (holderSub2, 3m) })
        {
            TransferResult pay = await payer.PrepareSendAsync([(to, amount)], 0, 1);
            await payer.RelaySendAsync(pay.TxMetadata);
            await IntegrationEnv.MineAsync(payerAddress, 1);
            await payer.RefreshAsync();
        }

        await IntegrationEnv.MineAsync(payerAddress, 12);
        await EventuallyAsync(async () =>
        {
            await holder.RefreshAsync();
            return (await holder.GetBalanceAsync()).unlocked == 6m;
        }, "the three coins to arrive and unlock");

        IReadOnlyList<OwnedOutput> coins = await holder.GetCoinsAsync(0);
        string mainCoin = coins.Single(c => c.SubaddrIndex.Minor == 0).KeyImage;
        string sub1Coin = coins.Single(c => c.SubaddrIndex.Minor == 1).KeyImage;
        string sub2Coin = coins.Single(c => c.SubaddrIndex.Minor == 2).KeyImage;

        // 1.5 XMR paid from the 2 XMR coin alone.
        TransferResult chosen = await holder.WithRefreshPausedAsync(() => holder.BuildFromCoinsAsync(0, [sub1Coin], [],
            () => holder.PrepareSendAsync([(payerAddress, 1.5m)], 0, 1), MoneroWalletService.SpentBy));
        Assert.Equal(new[] { sub1Coin }, MoneroWalletService.SpentBy(chosen));
        Assert.All(await holder.GetCoinsAsync(0), c => Assert.False(c.Frozen));

        // A payment whose coins the wallet picks also reports them, and they belong to the account (for the review labels).
        TransferResult picked = await holder.PrepareSendAsync([(payerAddress, 0.5m)], 0, 1);
        IReadOnlyList<string> spent = MoneroWalletService.SpentBy(picked);
        Assert.NotEmpty(spent);
        Assert.Equal(spent.Count, (await holder.CoinsSpentAsync(0, spent)).Count);
        _out.WriteLine($"a picked payment of 0.5 XMR spends {spent.Count} coin(s)");

        // More than the chosen coin holds is refused, since the other coins are out of reach during the build.
        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => holder.BuildFromCoinsAsync(0, [mainCoin], [],
            () => holder.PrepareSendAsync([(payerAddress, 1.5m)], 0, 1), MoneroWalletService.SpentBy));
        Assert.All(await holder.GetCoinsAsync(0), c => Assert.False(c.Frozen));

        // Send max from two chosen coins sweeps exactly those two.
        SweepAllResult sweep = await holder.BuildFromCoinsAsync(0, [mainCoin, sub2Coin], [],
            () => holder.PrepareSweepAllAsync(payerAddress, 0, 1), MoneroWalletService.SpentBy);
        Assert.Equal(new[] { mainCoin, sub2Coin }.Order(StringComparer.Ordinal), MoneroWalletService.SpentBy(sweep).Order(StringComparer.Ordinal));
        decimal swept = MoneroRpcClient.AtomicToXmr((ulong)sweep.AmountList.Sum(x => (decimal)x));
        _out.WriteLine($"sweep of the 1 and 3 XMR coins: {swept} XMR");
        Assert.InRange(swept, 3.9m, 4m);
        Assert.All(await holder.GetCoinsAsync(0), c => Assert.False(c.Frozen));

        // A lock that takes the files while the other coins are still held back (before the thaw) leaves them frozen in
        // the next session, and the reconcile thaws them because the vault lists none.
        WalletFiles? files = null;
        await Assert.ThrowsAsync<OperationCanceledException>(() => holder.BuildFromCoinsAsync<TransferResult>(0, [sub1Coin], [], async () =>
        {
            files = await holder.TakeFilesAsync();
            throw new OperationCanceledException("locked");
        }, MoneroWalletService.SpentBy));
        Assert.NotNull(files);
        using (files)
        {
            await using MoneroWalletService next = IntegrationEnv.NewService();
            await next.OpenAsync(b, files);
            Assert.True(next.Resumed);
            IReadOnlyList<OwnedOutput> held = await next.GetCoinsAsync(0);
            Assert.True(held.Single(c => c.KeyImage == mainCoin).Frozen, "the kept files hold the build's freeze");
            Assert.Equal(2, await next.ThawUnlistedAsync(held, []));
            Assert.All(await next.GetCoinsAsync(0), c => Assert.False(c.Frozen));
        }
    }

    internal static async Task EventuallyAsync(Func<Task<bool>> condition, string what)
    {
        // A wait ends as soon as its condition holds; the long limit is for GitHub's Intel Mac, the slowest runner.
        var deadline = DateTime.UtcNow.AddMinutes(10);
        while (DateTime.UtcNow < deadline)
        {
            if (await condition())
            {
                return;
            }

            await Task.Delay(1000);
        }

        throw new TimeoutException("Timed out waiting for " + what);
    }
}
