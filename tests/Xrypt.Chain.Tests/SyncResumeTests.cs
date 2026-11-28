using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises kept sync progress against a real monero-wallet-rpc on the private regtest chain. Files taken when a
/// backend stops open in a new backend at the same height and balance without a rescan, and the files of a different
/// wallet are rejected, after which the wallet is restored. Regtest only.
/// </summary>
public sealed class SyncResumeTests
{
    private readonly ITestOutputHelper _out;

    public SyncResumeTests(ITestOutputHelper output) => _out = output;

    private bool Skip()
    {
        if (IntegrationEnv.Configured && IntegrationEnv.IsRegtest)
        {
            return false;
        }

        _out.WriteLine("SKIPPED: sync resume tests need XRYPT_NETWORK=regtest (a private monerod --regtest chain).");
        return true;
    }

    private static async Task<(WalletCredentials secrets, string address)> NewWalletAsync()
    {
        await using MoneroWalletService gen = IntegrationEnv.NewService();
        (string seed, ulong height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials secrets = MoneroIntegrationTests.Secrets(seed, height);
        return (secrets, await gen.ValidateSeedOpensAsync(secrets));
    }

    [Fact]
    public async Task TakenFilesResumeHeightAndBalance()
    {
        if (Skip()) { return; }

        (WalletCredentials wallet, string address) = await NewWalletAsync();
        await IntegrationEnv.MineAsync(address, 12);

        WalletFiles? files;
        ulong height;
        decimal balance;
        await using (MoneroWalletService first = IntegrationEnv.NewService())
        {
            await first.OpenAsync(wallet);
            Assert.False(first.Resumed);
            await first.RefreshAsync();
            height = await first.GetHeightAsync();
            (balance, _) = await first.GetBalanceAsync();
            files = await first.TakeFilesAsync();
        }

        Assert.NotNull(files);
        using (files)
        {
            Assert.Equal(address, files!.Address);
            _out.WriteLine($"took {files.Cache.Length} bytes at height {height}, balance {balance}");

            // The wallet opens against a node that does not exist, so it cannot sync and the height and balance it shows
            // come from the files. A restored wallet would be at height 1 and empty.
            wallet.DaemonAddress = "http://127.0.0.1:9";
            await using MoneroWalletService second = IntegrationEnv.NewService();
            await second.OpenAsync(wallet, files);
            Assert.True(second.Resumed);
            Assert.Equal(height, await second.GetHeightAsync());
            Assert.True(balance > 0);
            Assert.Equal(balance, (await second.GetBalanceAsync()).balance);
        }
    }

    [Fact]
    public async Task ForeignFilesAreRejectedAndWalletRestores()
    {
        if (Skip()) { return; }

        (WalletCredentials mine, string mineAddress) = await NewWalletAsync();
        (WalletCredentials other, _) = await NewWalletAsync();

        // With the same ephemeral password the other wallet's files do open, and the address check rejects them.
        other.EphemeralWalletPassword = mine.EphemeralWalletPassword;
        WalletFiles? otherFiles;
        await using (MoneroWalletService o = IntegrationEnv.NewService())
        {
            await o.OpenAsync(other);
            otherFiles = await o.TakeFilesAsync();
        }

        Assert.NotNull(otherFiles);
        using (otherFiles)
        {
            mine.Address = mineAddress; // as the vault records it after the first open
            await using MoneroWalletService s = IntegrationEnv.NewService();
            await s.OpenAsync(mine, otherFiles);
            Assert.False(s.Resumed);
            Assert.Equal(mineAddress, await s.GetPrimaryAddressAsync());
        }
    }
}
