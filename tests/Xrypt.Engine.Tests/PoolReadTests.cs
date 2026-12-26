using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the second read of the transactions that wait in the node: the steps, what a failure leaves, and that
/// neither the old node nor a payment gets in between.</summary>
public sealed class PoolReadTests
{
    private const string Password = "file password";

    private static (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer, MoneroWalletService, CharSecret) Open()
    {
        var server = new CoinControlConcurrencyTests.ConcurrentFreezeRpcServer();
        var wallet = new MoneroWalletService("unused");
        var password = new CharSecret(Password);
        wallet.AttachRpcForTesting(new MoneroRpcClient(server.Endpoint), password);
        return (server, wallet, password);
    }

    [Fact]
    public async Task ReopensOnTheNodeTheWalletWasSwitchedToAndZeroesThePassword()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, CharSecret password) = Open();
        using (server)
        await using (wallet)
        {
            await wallet.SetDaemonAsync("http://node.example.org:18081");
            server.Calls.Clear();

            await wallet.ReadPoolAgainAsync();

            // The timed refresh rests until the node is set again, because open_wallet goes back to the first one. get_version
            // passes through the buffers that held the password.
            Assert.Equal(["auto_refresh", "store", "close_wallet", "open_wallet", "get_version", "set_daemon", "auto_refresh", "refresh"], server.Calls.Select(c => c.Method));
            Assert.Contains("false", server.Calls.First().ParamsJson, StringComparison.Ordinal);
            Assert.Contains(Password, server.Calls.Single(c => c.Method == "open_wallet").ParamsJson, StringComparison.Ordinal);
            Assert.Contains("node.example.org", server.Calls.Single(c => c.Method == "set_daemon").ParamsJson, StringComparison.Ordinal);
            Assert.True(password.IsDisposed);
            Assert.False(wallet.PoolReadDue);

            await wallet.ReadPoolAgainAsync(); // once is enough
            Assert.Equal(8, server.Calls.Count);
        }
    }

    [Fact]
    public async Task FailedRefreshIsRepeatedWithoutAnotherReopen()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            bool nodeDown = true;
            server.AsyncHandler = (method, _) => Task.FromResult<(object?, object?)>(
                method == "refresh" && nodeDown ? (null, new { code = -38, message = "no connection to daemon" }) : (new { }, null));

            await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => wallet.ReadPoolAgainAsync());
            Assert.True(wallet.PoolReadDue);

            nodeDown = false;
            await wallet.ReadPoolAgainAsync();
            Assert.False(wallet.PoolReadDue);
            Assert.Single(server.Calls, c => c.Method == "open_wallet");
            Assert.Equal(2, server.Calls.Count(c => c.Method == "refresh"));
        }
    }

    [Fact]
    public async Task WalletThatDoesNotOpenAgainIsReportedAndStaysDue()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            server.AsyncHandler = (method, _) => Task.FromResult<(object?, object?)>(
                method == "open_wallet" ? (null, new { code = -1, message = "Failed to open wallet" }) : (new { }, null));

            await Assert.ThrowsAsync<WalletReopenException>(() => wallet.ReadPoolAgainAsync());

            Assert.True(wallet.PoolReadDue);
            Assert.Single(server.Calls, c => c.Method == "auto_refresh"); // it stays off, so nothing goes out for a wallet that is not there
            Assert.DoesNotContain(server.Calls, c => c.Method == "refresh");
        }
    }

    /// <summary>A payment built while no wallet is open would fail, and one built from the wallet before the second read could
    /// spend coins that a waiting payment holds.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PaymentIsNotBuiltUntilTheWalletIsOpenAgain(bool everything)
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            string build = everything ? "sweep_all" : "transfer";
            var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            server.AsyncHandler = async (method, _) =>
            {
                if (method == "open_wallet")
                {
                    closed.TrySetResult();
                    await goOn.Task.ConfigureAwait(false);
                }

                return method switch
                {
                    "validate_address" => (new { valid = true }, null),
                    "transfer" => (new { tx_hash = "ab", tx_key = "cd", tx_metadata = "00" }, null),
                    "sweep_all" => (new { tx_hash_list = new[] { "ab" }, tx_key_list = new[] { "cd" }, amount_list = new[] { 1 }, fee_list = new[] { 1 }, tx_metadata_list = new[] { "00" } }, null),
                    _ => ((object?)new { }, (object?)null),
                };
            };

            Task read = wallet.ReadPoolAgainAsync();
            await closed.Task;
            Task built = everything ? wallet.PrepareSweepAllAsync("address", 0u) : wallet.PrepareSendAsync("address", 1m, 0);
            await Task.Delay(80);
            Assert.DoesNotContain(server.Calls, c => c.Method == build);

            goOn.SetResult();
            await read;
            await built;
            string[] order = server.Calls.Select(c => c.Method).Where(m => m is "open_wallet" || m == build).ToArray();
            Assert.Equal(["open_wallet", build], order);
        }
    }

    /// <summary>The files in the session folder hold a scan to go on from once the wallet was stored with every coin
    /// known.</summary>
    [Fact]
    public async Task ScanCountsAsStoredOnceTheWalletWasStoredWithIt()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            bool canStore = false;
            server.AsyncHandler = (method, _) => Task.FromResult<(object?, object?)>(
                method == "store" && !canStore ? (null, new { code = -1, message = "disk full" }) : (new { }, null));
            await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => wallet.ReadPoolAgainAsync());
            Assert.False(wallet.HasStoredScan);

            canStore = true;
            await wallet.ReadPoolAgainAsync();
            Assert.True(wallet.HasStoredScan);

            await wallet.CloseAsync();
            Assert.False(wallet.HasStoredScan);
        }
    }

    [Fact]
    public async Task PaymentWaitsUntilTheWalletIsOpenAgain()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            server.AsyncHandler = async (method, _) =>
            {
                if (method == "open_wallet")
                {
                    closed.TrySetResult();
                    await goOn.Task.ConfigureAwait(false);
                }

                return method == "relay_tx" ? (new { tx_hash = "ab" }, null) : ((object?)new { }, (object?)null);
            };

            Task read = wallet.ReadPoolAgainAsync();
            await closed.Task;
            Task<string> relay = wallet.RelaySendAsync("00");
            await Task.Delay(80);
            Assert.DoesNotContain(server.Calls, c => c.Method == "relay_tx");

            goOn.SetResult();
            await read;
            Assert.Equal("ab", await relay);
        }
    }

    [Fact]
    public async Task SleepZeroesThePasswordAndKeepsTheReadDue()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, CharSecret password) = Open();
        using (server)
        await using (wallet)
        {
            wallet.KillBackendNow();

            Assert.True(password.IsDisposed);
            Assert.True(wallet.PoolReadDue);
        }
    }

    [Fact]
    public async Task LockDoesNotWaitForAStalledStore()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, _) = Open();
        using (server)
        await using (wallet)
        {
            var stored = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            server.AsyncHandler = async (method, _) =>
            {
                if (method == "store")
                {
                    stored.TrySetResult();
                    await goOn.Task.ConfigureAwait(false); // wallet-rpc busy with a node that does not answer
                }

                return (new { }, null);
            };
            using var lockNow = new CancellationTokenSource();
            Task read = wallet.ReadPoolAgainAsync(lockNow.Token);
            await stored.Task;

            await lockNow.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => read.WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.Single(server.Calls, c => c.Method == "auto_refresh"); // it is not started again for a wallet being locked
            Assert.DoesNotContain(server.Calls, c => c.Method == "close_wallet");
            goOn.SetResult();
        }
    }

    [Fact]
    public async Task ClosingOrSkippingZeroesThePassword()
    {
        (CoinControlConcurrencyTests.ConcurrentFreezeRpcServer server, MoneroWalletService wallet, CharSecret password) = Open();
        using (server)
        {
            await wallet.CloseAsync();
            Assert.True(password.IsDisposed);
            Assert.False(wallet.PoolReadDue);
        }

        (server, wallet, password) = Open();
        using (server)
        await using (wallet)
        {
            wallet.SkipPoolRead();
            Assert.True(password.IsDisposed);
            Assert.False(wallet.PoolReadDue);
        }
    }
}
