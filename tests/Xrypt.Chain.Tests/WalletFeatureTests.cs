using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises wallet features against the real monero-wallet-rpc: wallets restored from keys or as view-only,
/// subaddresses and accounts that survive a lock, one transaction paying several recipients, message signatures and
/// reserve proofs. Tests that move funds need a regtest node for mining.
/// </summary>
public sealed class WalletFeatureTests
{
    private readonly ITestOutputHelper _out;

    public WalletFeatureTests(ITestOutputHelper output) => _out = output;

    private bool Skip(bool needsMining = false)
    {
        if (IntegrationEnv.Configured && (!needsMining || IntegrationEnv.IsRegtest))
        {
            return false;
        }

        _out.WriteLine(needsMining ? "SKIPPED: needs XRYPT_NETWORK=regtest (it mines blocks)." : IntegrationEnv.SkipReason);
        return true;
    }

    private static WalletCredentials Seed(string mnemonic, ulong height) => MoneroIntegrationTests.Secrets(mnemonic, height);

    private static async Task<WalletCredentials> NewSeedWalletAsync(MoneroWalletService svc)
    {
        (string mnemonic, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        return Seed(mnemonic, height);
    }

    [Fact]
    public async Task KeyAndViewOnlyRestoresShareSeedAddress()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials seed = await NewSeedWalletAsync(svc);
        await svc.OpenAsync(seed);
        string address = await svc.GetPrimaryAddressAsync();
        (string mnemonic, string viewKey, string spendKey) = await svc.GetKeysAsync();
        await svc.CloseAsync();

        Assert.Equal(seed.Mnemonic, mnemonic.Trim());
        Assert.Matches("^[0-9a-f]{64}$", viewKey);
        Assert.Matches("^[0-9a-f]{64}$", spendKey);

        var keys = new WalletCredentials
        {
            Kind = WalletKind.Keys,
            Network = seed.Network,
            Address = address,
            ViewKey = viewKey,
            SpendKey = spendKey,
            RestoreHeight = seed.RestoreHeight,
            DaemonAddress = seed.DaemonAddress,
            EphemeralWalletPassword = seed.EphemeralWalletPassword,
        };
        Assert.Equal(address, await svc.ValidateWalletOpensAsync(keys));

        var watch = new WalletCredentials
        {
            Kind = WalletKind.ViewOnly,
            Network = seed.Network,
            Address = address,
            ViewKey = viewKey,
            RestoreHeight = seed.RestoreHeight,
            DaemonAddress = seed.DaemonAddress,
            EphemeralWalletPassword = seed.EphemeralWalletPassword,
        };
        Assert.Equal(address, await svc.ValidateWalletOpensAsync(watch));

        // A view-only wallet has no spend key to return.
        await svc.OpenAsync(watch);
        (_, string watchView, string watchSpend) = await svc.GetKeysAsync();
        Assert.Equal(viewKey, watchView);
        Assert.True(string.IsNullOrEmpty(watchSpend.Trim('0')), "a watch-only wallet reported a spend key");
        await svc.CloseAsync();

        // Keys that do not belong to the address are refused. monero-wallet-rpc accepts them, because
        // generate_from_keys never checks, so the program verifies each key itself.
        WalletCredentials other = await NewSeedWalletAsync(svc);
        await svc.OpenAsync(other);
        (_, string otherView, string otherSpend) = await svc.GetKeysAsync();
        await svc.CloseAsync();

        watch.ViewKey = otherView;
        var wrongView = await Assert.ThrowsAsync<InvalidOperationException>(() => svc.ValidateWalletOpensAsync(watch));
        Assert.Contains("view key does not match", wrongView.Message);

        keys.SpendKey = otherSpend;
        var wrongSpend = await Assert.ThrowsAsync<InvalidOperationException>(() => svc.ValidateWalletOpensAsync(keys));
        Assert.Contains("spend key does not match", wrongSpend.Message);
    }

    [Fact]
    public async Task IssuedAddressesSurviveLock()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials wallet = await NewSeedWalletAsync(svc);
        wallet.SubaddressCounts[0] = 5;
        wallet.SubaddressCounts[2] = 3;

        await svc.OpenAsync(wallet);
        Assert.Equal(3, (await svc.GetAccountsAsync()).Accounts.Count);
        IReadOnlyList<AddressInfo> main = await svc.GetAddressesAsync(0);
        Assert.Equal(new uint[] { 0, 1, 2, 3, 4 }, main.Select(a => a.AddressIndex));
        Assert.Equal(3, (await svc.GetAddressesAsync(2)).Count);

        // The next subaddress continues the numbering and never repeats one already given out.
        (uint index, string address) = await svc.NewSubaddressAsync(0, string.Empty);
        Assert.Equal(5u, index);
        Assert.DoesNotContain(address, main.Select(a => a.Address));

        (uint account, _) = await svc.NewAccountAsync();
        Assert.Equal(3u, account);
    }

    [Fact]
    public async Task ManySubaddressesStillOpen()
    {
        if (Skip()) { return; }

        // Some supported wallet-rpc releases create at most 64 per call, so 150 needs three calls.
        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials wallet = await NewSeedWalletAsync(svc);
        wallet.SubaddressCounts[1] = 150;

        await svc.OpenAsync(wallet);
        IReadOnlyList<AddressInfo> addresses = await svc.GetAddressesAsync(1);
        Assert.Equal(150, addresses.Count);
        Assert.Equal(150, addresses.Select(a => a.Address).Distinct().Count());
        (uint index, _) = await svc.NewSubaddressAsync(1, string.Empty);
        Assert.Equal(150u, index);
    }

    [Fact]
    public async Task MultiRecipientSendAndProofsVerify()
    {
        if (Skip(needsMining: true)) { return; }

        await using MoneroWalletService payer = IntegrationEnv.NewService();
        await using MoneroWalletService payee = IntegrationEnv.NewService();
        WalletCredentials a = await NewSeedWalletAsync(payer);
        WalletCredentials b = await NewSeedWalletAsync(payee);
        b.SubaddressCounts[0] = 3;

        await payer.OpenAsync(a);
        string addressA = await payer.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(addressA, 75); // coinbase outputs unlock after 60 blocks
        await EventuallyAsync(async () =>
        {
            await payer.RefreshAsync();
            return (await payer.GetBalanceAsync()).unlocked > 10m;
        }, "the payer's mined coins to unlock");

        await payee.OpenAsync(b);
        IReadOnlyList<AddressInfo> subs = await payee.GetAddressesAsync(0);
        Assert.Equal(3, subs.Count);
        Assert.All(subs, s => Assert.False(s.Used));

        TransferResult tx = await payer.PrepareSendAsync([(subs[1].Address, 1.5m), (subs[2].Address, 2.25m)], 0, 1);
        Assert.Equal(3.75m, MoneroRpcClient.AtomicToXmr(tx.Amount));
        Assert.True(tx.Fee > 0);
        string hash = await payer.RelaySendAsync(tx.TxMetadata);
        _out.WriteLine($"sent {hash}, fee {MoneroRpcClient.AtomicToXmr(tx.Fee)}");

        await IntegrationEnv.MineAsync(addressA, 12);
        await EventuallyAsync(async () =>
        {
            await payee.RefreshAsync();
            return (await payee.GetBalanceAsync()).balance == 3.75m;
        }, "both payments to arrive");

        IReadOnlyList<AddressInfo> after = await payee.GetAddressesAsync(0);
        Assert.False(after[0].Used);
        Assert.True(after[1].Used);
        Assert.True(after[2].Used);
        IReadOnlyList<TransferEntry> history = await payee.GetHistoryAsync(0);
        Assert.Equal(new uint[] { 1, 2 }, history.Where(t => t.TxId == hash).Select(t => t.SubaddrIndex.Minor).OrderBy(i => i));

        // A message signature proves control of the address, and nothing else verifies against it.
        string signature = await payer.SignMessageAsync("I own this address");
        Assert.True(await payee.VerifyMessageAsync("I own this address", addressA, signature));
        Assert.False(await payee.VerifyMessageAsync("I own this addresS", addressA, signature));
        Assert.False(await payee.VerifyMessageAsync("I own this address", subs[0].Address, signature));

        // A view-key signature proves possession of the view key alone, not control of the funds.
        string viewSignature = await payer.SignMessageWithViewKeyAsync("I own this address");
        Assert.False(await payee.VerifyMessageAsync("I own this address", addressA, viewSignature));
        Assert.Equal((true, "view"), await payee.VerifyMessageWithTypeAsync("I own this address", addressA, viewSignature));
        Assert.Equal((true, "spend"), await payee.VerifyMessageWithTypeAsync("I own this address", addressA, signature));

        // With a reserve proof the payee proves it holds what it received.
        await IntegrationEnv.MineAsync(addressA, 10);
        await payee.RefreshAsync();
        string proof = await payee.GetReserveProofAsync(null, 0, "audit 2026");
        (bool good, decimal total, decimal spent) = await payer.CheckReserveProofAsync(subs[0].Address, "audit 2026", proof);
        Assert.True(good);
        Assert.Equal(3.75m, total);
        Assert.Equal(0m, spent);
        (bool forged, _, _) = await payer.CheckReserveProofAsync(subs[0].Address, "audit 2027", proof);
        Assert.False(forged);
    }

    [Fact]
    public async Task AccountReserveProofIsScopedToAccount()
    {
        if (Skip(needsMining: true)) { return; }

        await using MoneroWalletService wallet = IntegrationEnv.NewService();
        WalletCredentials secrets = await NewSeedWalletAsync(wallet);
        await wallet.OpenAsync(secrets);

        string acct0Addr = await wallet.GetPrimaryAddressAsync();
        await IntegrationEnv.MineAsync(acct0Addr, 75);
        await EventuallyAsync(async () =>
        {
            await wallet.RefreshAsync();
            return (await wallet.GetBalanceAsync()).unlocked > 10m;
        }, "mined coins to unlock");

        (uint acct1, string acct1Addr) = await wallet.NewAccountAsync();
        TransferResult tx = await wallet.PrepareSendAsync([(acct1Addr, 2.5m)], 0, 1);
        await wallet.RelaySendAsync(tx.TxMetadata);

        await IntegrationEnv.MineAsync(acct0Addr, 12);
        await EventuallyAsync(async () =>
        {
            await wallet.RefreshAsync();
            return (await wallet.GetBalanceAsync(acct1)).unlocked == 2.5m;
        }, "internal transfer into account 1 to unlock");

        await wallet.RefreshAsync();
        // Account 0 still holds coinbase outputs within their 60-block lock, and a whole-account proof covers them
        // as well, since wallet-rpc selects unspent and unfrozen outputs whether locked or not.
        decimal acct0Coins = (await wallet.GetCoinsAsync(0)).Where(c => !c.Frozen).Sum(c => MoneroRpcClient.AtomicToXmr(c.Amount));
        Assert.True(acct0Coins > 2.5m);

        string proof1 = await wallet.GetReserveProofAsync(null, acct1, "acct 1 only");
        (bool good1, decimal total1, decimal spent1) = await wallet.CheckReserveProofAsync(acct0Addr, "acct 1 only", proof1);
        Assert.True(good1);
        Assert.Equal(2.5m, total1);
        Assert.Equal(0m, spent1);

        string proof0 = await wallet.GetReserveProofAsync(null, 0, "acct 0 only");
        (bool good0, decimal total0, _) = await wallet.CheckReserveProofAsync(acct0Addr, "acct 0 only", proof0);
        Assert.True(good0);
        Assert.Equal(acct0Coins, total0);

        string proofAll = await wallet.GetAllAccountsReserveProofAsync("all accounts");
        (bool goodAll, decimal totalAll, _) = await wallet.CheckReserveProofAsync(acct0Addr, "all accounts", proofAll);
        Assert.True(goodAll);
        Assert.Equal(acct0Coins + 2.5m, totalAll);
    }

    [Fact]
    public async Task NodeSwitchWorksWhileOpen()
    {
        if (Skip()) { return; }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials wallet = await NewSeedWalletAsync(svc);
        await svc.OpenAsync(wallet);
        await svc.SetDaemonAsync(IntegrationEnv.Daemon!);
        await svc.RefreshAsync();
        Assert.True(await svc.GetHeightAsync() > 0);
        await Assert.ThrowsAsync<ArgumentException>(() => svc.SetDaemonAsync("not a url"));
    }

    /// <summary>
    /// Checks that rescan_spent, which sends every key image of the wallet to the node and which monero-wallet-rpc runs
    /// for any node (only monero-wallet-cli requires a trusted one), is allowed only with a local node. After a switch to
    /// any other node it is refused before anything is sent.
    /// </summary>
    [Fact]
    public async Task RescanSpentRequiresLocalNode()
    {
        if (Skip()) { return; }

        if (!DaemonAddress.IsLoopback(IntegrationEnv.Daemon))
        {
            _out.WriteLine("SKIPPED: needs a node on this computer.");
            return;
        }

        await using MoneroWalletService svc = IntegrationEnv.NewService();
        WalletCredentials wallet = await NewSeedWalletAsync(svc);
        await svc.OpenAsync(wallet);
        Assert.True(svc.NodeIsLocal);
        await svc.RescanSpentAsync();

        // A node that is not on this computer. set_daemon only records it, but the wallet-rpc background refresh,
        // which runs on the same thread that answers calls, may try it before the switch back. A name that never
        // resolves (RFC 6761) fails immediately, whereas an address that drops packets (TEST-NET 192.0.2.1 on CI
        // runners) would block that thread until the call timed out.
        await svc.SetDaemonAsync("http://node.invalid:18081");
        Assert.False(svc.NodeIsLocal);
        await Assert.ThrowsAsync<InvalidOperationException>(() => svc.RescanSpentAsync());

        await svc.SetDaemonAsync(IntegrationEnv.Daemon!);
        Assert.True(svc.NodeIsLocal);
        await svc.RescanSpentAsync();
    }

    private async Task EventuallyAsync(Func<Task<bool>> condition, string what)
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
