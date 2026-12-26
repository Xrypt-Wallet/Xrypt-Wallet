using System.Diagnostics;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Checks that a payment still waiting for its block is known again after a lock. The wallet is restored and scans from its
/// restore height, and wallet-rpc looks at the waiting transactions before it has found the coins they spend. A wallet that
/// shows the payment as missing, and its coins as unspent, lets the user pay a second time. No other test may mine
/// meanwhile, since its block would take the payment.
/// </summary>
[Collection(nameof(OwnChainHeight))]
public sealed class WaitingPaymentTests(ITestOutputHelper output)
{
    private const string Miner = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    private const string Passphrase = "tangerine meadow 41";

    private static EnteredKeys Keys() => new(new CharSecret(Passphrase), CharSecret.RandomHex(24));

    private static async Task<ulong> TipAsync() => await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null, default);

    private static async Task OpenAsync(MoneroWalletService wallet, WalletCredentials secrets, bool secure)
    {
        if (!secure)
        {
            await wallet.OpenAsync(secrets);
            return;
        }

        using EnteredKeys keys = Keys();
        await wallet.OpenAsync(secrets, kept: null, keys);
    }

    /// <summary>Waits as the wallet screen does, for the timed refresh of the backend, and then reads the waiting
    /// transactions again before the wallet counts as synced.</summary>
    private static async Task SyncAsync(MoneroWalletService wallet)
    {
        ulong tip = await TipAsync();
        var clock = Stopwatch.StartNew();
        while (await wallet.GetHeightAsync() + 1 < tip)
        {
            Assert.True(clock.Elapsed < TimeSpan.FromMinutes(3), "The wallet did not sync.");
            await Task.Delay(500);
        }

        Assert.True(wallet.PoolReadDue);
        await wallet.ReadPoolAgainAsync();
        Assert.False(wallet.PoolReadDue);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PaymentWaitingForItsBlockIsKnownAfterARestore(bool secure)
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine("Needs a private chain. " + IntegrationEnv.SkipReason);
            return;
        }

        string seed, shop, address;
        WalletCredentials secrets;
        await using (MoneroWalletService gen = IntegrationEnv.NewService())
        {
            seed = (await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic;
            shop = await gen.ValidateSeedOpensAsync(MoneroIntegrationTests.Secrets((await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic, 0));
            secrets = MoneroIntegrationTests.Secrets(seed, await TipAsync());
            if (secure)
            {
                secrets.EphemeralWalletPassword = string.Empty;
                using EnteredKeys keys = Keys();
                address = await gen.ValidateSecureWalletAsync(secrets, keys, kept: null);
            }
            else
            {
                address = await gen.ValidateSeedOpensAsync(secrets);
            }
        }

        // The first step of the scan holds about a thousand blocks and none of the coins.
        await IntegrationEnv.MineAsync(Miner, 1300);
        await IntegrationEnv.MineAsync(address, 40);
        await IntegrationEnv.MineAsync(Miner, 70);

        string txid;
        decimal left;
        IReadOnlyList<string> spent;
        await using (MoneroWalletService before = IntegrationEnv.NewService())
        {
            await OpenAsync(before, secrets, secure);
            await SyncAsync(before);
            TransferResult payment = await before.PrepareSendAsync(shop, 120m, 0);
            txid = await before.RelaySendAsync(payment.TxMetadata);
            spent = MoneroWalletService.SpentBy(payment);
            (left, _) = await before.GetBalanceAsync();
        }

        await using MoneroWalletService after = IntegrationEnv.NewService();
        await OpenAsync(after, secrets, secure);
        await SyncAsync(after);

        TransferEntry row = Assert.Single(await after.GetHistoryAsync(), t => t.TxId == txid);
        output.WriteLine($"secure {secure}: listed as {row.Type} {XmrAmount.Format(row.Amount)}, balance {(await after.GetBalanceAsync()).balance}");
        Assert.Equal("pending", row.Type);
        Assert.Equal(120_000_000_000_000UL, row.Amount);
        Assert.Equal(left, (await after.GetBalanceAsync()).balance);
        Assert.DoesNotContain(await after.GetCoinsAsync(0), c => !c.Spent && spent.Contains(c.KeyImage));

        // The same backend goes on: it still syncs by itself and can pay.
        await IntegrationEnv.MineAsync(Miner, 1);
        await after.RefreshAsync();
        Assert.Equal("out", Assert.Single(await after.GetHistoryAsync(), t => t.TxId == txid).Type);
        Assert.NotEmpty((await after.PrepareSendAsync(shop, 5m, 0)).TxMetadata);
    }

    /// <summary>A wallet that resumes from kept files knows its coins when it looks at the waiting transactions, so it finds its
    /// payment at the first look, whether the files were kept after the payment or, as after a sleep, before it. The wallet
    /// screen relies on that when it leaves out the second.</summary>
    [Fact]
    public async Task ResumedWalletKnowsAPaymentThatWaits()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine("Needs a private chain. " + IntegrationEnv.SkipReason);
            return;
        }

        await using MoneroWalletService gen = IntegrationEnv.NewService();
        WalletCredentials secrets = MoneroIntegrationTests.Secrets((await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic, await TipAsync());
        string address = await gen.ValidateSeedOpensAsync(secrets);
        await IntegrationEnv.MineAsync(address, 20);
        await IntegrationEnv.MineAsync(Miner, 70);

        WalletFiles before, after;
        string txid;
        decimal left;
        await using (MoneroWalletService first = IntegrationEnv.NewService())
        {
            await first.OpenAsync(secrets);
            await SyncAsync(first);
            before = (await first.TakeFilesAsync())!;
        }

        await using (MoneroWalletService paying = IntegrationEnv.NewService())
        {
            await paying.OpenAsync(secrets, before);
            await SyncAsync(paying);
            TransferResult payment = await paying.PrepareSendAsync(Miner, 50m, 0);
            txid = await paying.RelaySendAsync(payment.TxMetadata);
            (left, _) = await paying.GetBalanceAsync();
            after = (await paying.TakeFilesAsync())!;
        }

        foreach ((string when, WalletFiles files) in new[] { ("after", after), ("before", before) })
        {
            await using MoneroWalletService next = IntegrationEnv.NewService();
            await next.OpenAsync(secrets, files);
            Assert.True(next.Resumed);
            await next.RefreshAsync();
            Assert.True(next.PoolReadDue);
            _ = await next.GetWholeHistoryAsync(); // lists what it finds in the node from the next call on
            TransferEntry row = Assert.Single(await next.GetWholeHistoryAsync(), t => t.TxId == txid);
            output.WriteLine($"files kept {when} the payment: {row.Type} {XmrAmount.Format(row.Amount)}, balance {(await next.GetBalanceAsync()).balance}");
            Assert.Equal("pending", row.Type);
            Assert.Equal(left, (await next.GetBalanceAsync()).balance);
            files.Dispose();
        }
    }

    /// <summary>A Send max leaves no change, so without the second read nothing at all shows that it was sent.</summary>
    [Fact]
    public async Task WaitingSendMaxEmptiesTheBalanceAfterARestore()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine("Needs a private chain. " + IntegrationEnv.SkipReason);
            return;
        }

        await using MoneroWalletService gen = IntegrationEnv.NewService();
        WalletCredentials secrets = MoneroIntegrationTests.Secrets((await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic, await TipAsync());
        string address = await gen.ValidateSeedOpensAsync(secrets);
        await IntegrationEnv.MineAsync(Miner, 1300);
        await IntegrationEnv.MineAsync(address, 3);
        await IntegrationEnv.MineAsync(Miner, 70);

        string txid;
        await using (MoneroWalletService before = IntegrationEnv.NewService())
        {
            await before.OpenAsync(secrets);
            await SyncAsync(before);
            SweepAllResult sweep = await before.PrepareSweepAllAsync(Miner, 0u);
            txid = Assert.Single(sweep.TxHashList);
            await before.RelaySendAsync(sweep.TxMetadataList[0]);
        }

        await using MoneroWalletService after = IntegrationEnv.NewService();
        await after.OpenAsync(secrets);
        await SyncAsync(after);
        Assert.Equal("pending", Assert.Single(await after.GetHistoryAsync(), t => t.TxId == txid).Type);
        Assert.Equal(0m, (await after.GetBalanceAsync()).balance);
    }
}
