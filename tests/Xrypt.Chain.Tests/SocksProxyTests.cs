using System.Text;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Exercises the Tor and SOCKS proxy modes against the real monero-wallet-rpc, with a stand-in proxy in place of Tor.
/// With <c>--proxy</c>, wallet-rpc refuses to open or create a wallet for a node it cannot verify unless it is given
/// <c>--daemon-ssl-allow-any-cert</c>, without which no clearnet node would work in these modes.
/// </summary>
public sealed class SocksProxyTests
{
    private readonly ITestOutputHelper _out;

    public SocksProxyTests(ITestOutputHelper output) => _out = output;

    private bool Skip()
    {
        if (IntegrationEnv.Configured)
        {
            return false;
        }

        _out.WriteLine(IntegrationEnv.SkipReason);
        return true;
    }

    [Fact]
    public async Task WalletReachesNodeThroughSocksProxy()
    {
        if (Skip()) { return; }

        await using var proxy = new TestSocksProxy();
        WalletRpcOptions options = IntegrationEnv.Options with { ProxyAddress = proxy.Address };
        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, options);

        (string mnemonic, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        WalletCredentials wallet = MoneroIntegrationTests.Secrets(mnemonic, height);
        await svc.OpenAsync(wallet);
        await svc.RefreshAsync();
        Assert.True(await svc.GetHeightAsync() > 0);

        _out.WriteLine($"proxy saw {proxy.Socks4Connections} SOCKS4 and {proxy.Socks5Connections} SOCKS5 connections");
        Assert.True(proxy.Socks4Connections > 0, "monero-wallet-rpc reached its node through the proxy");
    }

    /// <summary>
    /// Inspects everything that crosses the proxy (in place of Tor) while a seed is created, a wallet is restored and
    /// synced and, on regtest, a payment is sent: every byte in both directions and each requested destination. None of
    /// it may contain the seed, a private key or the wallet file password, and every connection must go to the
    /// wallet's node. The seed reaches monero-wallet-rpc over 127.0.0.1 alone, never through the proxy.
    /// </summary>
    [Fact]
    public async Task ProxyTrafficCarriesNoSecrets()
    {
        if (Skip()) { return; }

        await using var proxy = new TestSocksProxy();
        WalletRpcOptions options = IntegrationEnv.Options with { ProxyAddress = proxy.Address };

        string mnemonic;
        ulong height;
        await using (var gen = new MoneroWalletService(IntegrationEnv.WalletRpc!, options))
        {
            (mnemonic, height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
        }

        WalletCredentials wallet = MoneroIntegrationTests.Secrets(mnemonic, height);
        string viewKey;
        string spendKey;
        bool paid = false;
        await using (var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, options))
        {
            await svc.OpenAsync(wallet);
            string address = await svc.GetPrimaryAddressAsync();
            if (IntegrationEnv.IsRegtest)
            {
                await IntegrationEnv.MineAsync(address, 80); // mined directly on monerod; coinbase outputs unlock after 60 blocks
                await svc.RefreshAsync();
                TransferResult prepared = await svc.PrepareSendAsync(address, 1.5m, priority: 1);
                await svc.RelaySendAsync(prepared.TxMetadata);
                await IntegrationEnv.MineAsync(address, 2);
                paid = true;
            }

            await svc.RefreshAsync();
            (_, viewKey, spendKey) = await svc.GetKeysAsync();
        }

        // The program's own node probe takes the same route.
        await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, proxy.Address);

        var node = new Uri(IntegrationEnv.Daemon!);
        IReadOnlyList<ProxyTarget> targets = proxy.Targets;
        IReadOnlyList<byte[]> carried = proxy.Carried;
        _out.WriteLine($"proxy carried {carried.Sum(c => (long)c.Length)} bytes over {targets.Count} connections " +
                       $"({proxy.Socks4Connections} SOCKS4, {proxy.Socks5Connections} SOCKS5){(paid ? ", a payment among them" : string.Empty)}");
        Assert.True(proxy.Socks4Connections > 0, "monero-wallet-rpc went through the proxy");
        Assert.Equal(0, proxy.Socks5Connections); // the app's probe speaks SOCKS4a like wallet-rpc (S1-04)
        Assert.All(targets, t => Assert.True(t.Host == node.Host && t.Port == node.Port, $"a connection went to {t.Host}:{t.Port}, not the node"));

        var secrets = new List<(string What, byte[] Bytes)>();
        string[] words = mnemonic.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(25, words.Length);
        for (int i = 0; i + 3 <= words.Length; i++)
        {
            foreach (string gap in new[] { " ", "+", "%20", "\\u0020" })
            {
                secrets.Add(($"seed words {i + 1}-{i + 3}", Encoding.ASCII.GetBytes(string.Join(gap, words, i, 3))));
            }
        }

        foreach ((string name, string hex) in new[] { ("the private spend key", spendKey), ("the private view key", viewKey) })
        {
            Assert.Equal(64, hex.Length);
            secrets.Add((name + " in hex", Encoding.ASCII.GetBytes(hex.ToLowerInvariant())));
            secrets.Add((name + " in HEX", Encoding.ASCII.GetBytes(hex.ToUpperInvariant())));
            secrets.Add((name + " as bytes", Convert.FromHexString(hex)));
        }

        secrets.Add(("the wallet file's password", Encoding.ASCII.GetBytes(wallet.EphemeralWalletPassword)));

        foreach ((string what, byte[] needle) in secrets)
        {
            Assert.False(carried.Any(c => c.AsSpan().IndexOf(needle) >= 0), what + " crossed the proxy");
        }
    }

    /// <summary>
    /// Checks that a node given by name is resolved by the proxy (Tor) and not on this computer, where the lookup would
    /// tell the local DNS server which node the wallet uses, bypassing Tor. Both monero-wallet-rpc (SOCKS4a) and the
    /// program's own probe (SOCKS4a too) have to pass the name to the proxy.
    /// </summary>
    [Fact]
    public async Task NodeNameIsResolvedByProxy()
    {
        if (Skip()) { return; }

        var node = new Uri(IntegrationEnv.Daemon!);
        if (node.Host != "127.0.0.1")
        {
            _out.WriteLine("SKIPPED: this needs a node on 127.0.0.1, reached by the name localhost.");
            return;
        }

        string byName = $"{node.Scheme}://localhost:{node.Port}";
        await using var proxy = new TestSocksProxy();
        WalletRpcOptions options = IntegrationEnv.Options with { ProxyAddress = proxy.Address };
        await using (var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, options))
        {
            (string mnemonic, ulong height) = await svc.GenerateNewSeedAsync(IntegrationEnv.Network, byName);
            WalletCredentials wallet = MoneroIntegrationTests.Secrets(mnemonic, height);
            wallet.DaemonAddress = byName;
            await svc.OpenAsync(wallet);
            await svc.RefreshAsync();
        }

        await MoneroDiagnostics.ProbeDaemonAsync(byName, proxy.Address);

        IReadOnlyList<ProxyTarget> targets = proxy.Targets;
        _out.WriteLine("proxy targets: " + string.Join(", ", targets.Select(t => $"{t.Host}:{t.Port}{(t.ByName ? " by name" : string.Empty)}").Distinct()));
        Assert.True(proxy.Socks4Connections > 0 && proxy.Socks5Connections == 0, "both went through the proxy, by SOCKS4a");
        Assert.All(targets, t => Assert.True(t.ByName && t.Host == "localhost", $"{t.Host}:{t.Port} was looked up on this computer"));
    }
}
