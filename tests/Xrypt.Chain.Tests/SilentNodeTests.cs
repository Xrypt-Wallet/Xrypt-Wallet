using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xrypt.Engine.Money;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Checks what is left of a wallet whose node takes connections and says nothing. monero-wallet-rpc has one thread and waits
/// minutes for such a node, so it can be asked neither for another node nor for its files. It is ended, and another one goes
/// on from what it stored when its scan was done.
/// </summary>
[Collection(nameof(OwnChainHeight))]
public sealed class SilentNodeTests(ITestOutputHelper output)
{
    private const string Miner = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    /// <summary>Passes connections on to the node until <see cref="IsSilent"/> is set. Then it still takes them, and nothing comes
    /// back.</summary>
    private sealed class QuietNode : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public QuietNode(Uri node)
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        _ = Task.Run(() => ServeAsync(client, node));
                    }
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
                {
                    // the test is over
                }
            });
        }

        public volatile bool IsSilent;

        public string Address => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public void Dispose() => _listener.Dispose();

        private async Task ServeAsync(TcpClient client, Uri node)
        {
            using TcpClient from = client;
            using var to = new TcpClient();
            try
            {
                await to.ConnectAsync(node.Host, node.Port).ConfigureAwait(false);
                await Task.WhenAny(PassOnAsync(from.GetStream(), to.GetStream()), PassOnAsync(to.GetStream(), from.GetStream())).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is SocketException or IOException)
            {
                // the connection is over
            }
        }

        private async Task PassOnAsync(NetworkStream from, NetworkStream to)
        {
            byte[] chunk = new byte[64 * 1024];
            try
            {
                while (await from.ReadAsync(chunk).ConfigureAwait(false) is > 0 and var read)
                {
                    while (IsSilent)
                    {
                        await Task.Delay(100).ConfigureAwait(false);
                    }

                    await to.WriteAsync(chunk.AsMemory(0, read)).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException)
            {
                // the connection is over
            }
        }
    }

    [Fact]
    public async Task WalletGoesOnFromWhatItsBackendStored()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine("Needs a private chain. " + IntegrationEnv.SkipReason);
            return;
        }

        await using MoneroWalletService gen = IntegrationEnv.NewService();
        ulong tip = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null, default);
        WalletCredentials secrets = MoneroIntegrationTests.Secrets((await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic, tip);
        string address = await gen.ValidateSeedOpensAsync(secrets);
        await IntegrationEnv.MineAsync(address, 5);
        await IntegrationEnv.MineAsync(Miner, 70);

        using var node = new QuietNode(new Uri(IntegrationEnv.Daemon!));
        secrets.DaemonAddress = node.Address;
        await using MoneroWalletService wallet = IntegrationEnv.NewService();
        await wallet.OpenAsync(secrets);
        await wallet.RefreshAsync();
        Assert.False(wallet.HasStoredScan); // found, and only its backend knows
        await wallet.ReadPoolAgainAsync();
        Assert.True(wallet.HasStoredScan);
        ulong height = await wallet.GetHeightAsync();
        (decimal balance, _) = await wallet.GetBalanceAsync();
        Assert.True(balance > 0);

        node.IsSilent = true;
        await HeldUpAsync(wallet);

        var clock = Stopwatch.StartNew();
        using WalletFiles? stored = await wallet.EndAndTakeStoredAsync(address);
        output.WriteLine($"ended and read in {clock.Elapsed.TotalSeconds:0.0} s: {stored?.Cache.Length} bytes at height {height}");
        Assert.NotNull(stored);
        Assert.False(wallet.IsOpen);

        // Opened without any node, so what it shows comes from the files.
        secrets.DaemonAddress = "http://127.0.0.1:9";
        await using MoneroWalletService next = IntegrationEnv.NewService();
        await next.OpenAsync(secrets, stored);
        Assert.True(next.Resumed);
        Assert.Equal(height, await next.GetHeightAsync());
        Assert.Equal(balance, (await next.GetBalanceAsync()).balance);
    }

    /// <summary>Before the scan is done the files hold the wallet and none of its coins. A wallet that resumed from those would
    /// count as one that knew its coins from the start, so there is nothing to go on from.</summary>
    [Fact]
    public async Task WalletThatHasNotFinishedItsScanStartsAgain()
    {
        if (!IntegrationEnv.Configured || !IntegrationEnv.IsRegtest)
        {
            output.WriteLine("Needs a private chain. " + IntegrationEnv.SkipReason);
            return;
        }

        await using MoneroWalletService gen = IntegrationEnv.NewService();
        WalletCredentials secrets = MoneroIntegrationTests.Secrets((await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!)).mnemonic, 0);
        string address = await gen.ValidateSeedOpensAsync(secrets);
        using var node = new QuietNode(new Uri(IntegrationEnv.Daemon!)) { IsSilent = true };
        secrets.DaemonAddress = node.Address;
        await using MoneroWalletService wallet = IntegrationEnv.NewService();
        await wallet.OpenAsync(secrets);
        await HeldUpAsync(wallet);

        Assert.Null(await wallet.EndAndTakeStoredAsync(address));
        Assert.False(wallet.IsOpen);
    }

    /// <summary>Waits until the backend answers nothing any more: it asks its node every 20 seconds, and hangs from then on.</summary>
    private static async Task HeldUpAsync(MoneroWalletService wallet)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            using var moment = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                await wallet.GetHeightAsync(moment.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            Assert.True(clock.Elapsed < TimeSpan.FromMinutes(2), "The backend still answers.");
            await Task.Delay(500);
        }
    }
}
