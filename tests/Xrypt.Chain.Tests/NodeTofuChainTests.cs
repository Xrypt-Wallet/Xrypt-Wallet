using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Checks trust on first use against the real monero-wallet-rpc. The TLS relay of <see cref="NodePinChainTests"/> stands in
/// front of the node with a self-signed certificate, reached as a node on another computer would be: through one of this
/// computer's network addresses, or by name through a SOCKS4a proxy (a node on this computer is never read first). A wallet
/// that has no pin for it starts pinned to the certificate read at launch and syncs, without
/// <c>--daemon-ssl-allow-any-cert</c>; an impostor that takes the node's place after the read syncs nothing and the
/// program's check reports its certificate; a node the user chose not to check starts unchecked and syncs as in 1.0.6.
/// Each test mines the blocks it needs, so it also passes on a chain that starts at its genesis block, as in CI.
/// </summary>
public sealed class NodeTofuChainTests(ITestOutputHelper output)
{
    private bool Skip()
    {
        if (IntegrationEnv.Configured && DaemonAddress.TryParse(IntegrationEnv.Daemon, out Uri node) && node.Scheme == Uri.UriSchemeHttp)
        {
            return false;
        }

        output.WriteLine(IntegrationEnv.Configured ? "SKIPPED: needs an http:// node to put the TLS relay in front of." : IntegrationEnv.SkipReason);
        return true;
    }

    private static WalletRpcOptions Options(string? proxy = null) =>
        IntegrationEnv.Options with { ProxyAddress = proxy, AllowMismatchedDaemonVersion = IntegrationEnv.IsRegtest };

    /// <summary>Makes a wallet on <paramref name="address"/> without a pin, then grows the chain past the wallet's restore
    /// height and returns the node's tip and the address the blocks paid.</summary>
    private static async Task<(WalletCredentials Wallet, ulong Tip, string Miner)> NewWalletOnAsync(string address)
    {
        string mnemonic;
        ulong height;
        string own;
        await using (MoneroWalletService gen = IntegrationEnv.NewService())
        {
            (mnemonic, height) = await gen.GenerateNewSeedAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            own = await gen.ValidateSeedOpensAsync(MoneroIntegrationTests.Secrets(mnemonic, height));
        }

        await IntegrationEnv.MineAsync(own, 3);
        ulong tip = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        WalletCredentials wallet = MoneroIntegrationTests.Secrets(mnemonic, height);
        wallet.DaemonAddress = address;
        return (wallet, tip, own);
    }

    [Fact]
    public async Task UnpinnedWalletIsReadFirstAndSyncs()
    {
        if (Skip()) { return; }

        if (OwnNonLoopbackAddress() is not { } lan)
        {
            output.WriteLine("SKIPPED: needs a network address of this computer other than loopback.");
            return;
        }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        await using var front = new SwitchingRelay(lan, relay.Port);
        string address = $"https://{lan}:{front.Port}";
        (WalletCredentials wallet, ulong tip, _) = await NewWalletOnAsync(address);
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(address));

        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, Options());
        using MoneroRpcClient client = await backend.StartFromSeedAsync(wallet);
        Assert.Equal(NodePin.Of(cert), backend.SessionCertificate?.Fingerprint);
        Assert.False(backend.PassedAllowAnyCert, "the backend checks the certificate it was started with");

        await client.RefreshAsync();
        ulong height = (await client.GetHeightAsync()).Height;
        Assert.True(height >= tip, $"the wallet synced to the tip under the certificate read at launch ({height} of {tip})");
        Assert.True(relay.Handshakes > 0, "monero-wallet-rpc reached the node over TLS");
        Assert.Empty(wallet.NodePins); // nothing was pinned by itself
    }

    [Fact]
    public async Task UnpinnedWalletIsReadFirstThroughSocks4a()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        await using var proxy = new TestSocksProxy(new Dictionary<string, string> { ["node.test"] = "127.0.0.1" });
        string address = $"https://node.test:{relay.Port}";
        (WalletCredentials wallet, ulong tip, _) = await NewWalletOnAsync(address);

        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, Options(proxy.Address));
        using MoneroRpcClient client = await backend.StartFromSeedAsync(wallet);
        Assert.Equal(NodePin.Of(cert), backend.SessionCertificate?.Fingerprint);
        Assert.False(backend.PassedAllowAnyCert, "the backend checks the certificate it was started with, through the proxy too");

        await client.RefreshAsync();
        ulong height = (await client.GetHeightAsync()).Height;
        Assert.True(height >= tip, $"the wallet synced through the proxy to the tip ({height} of {tip})");
        Assert.Contains(proxy.Targets, t => t.Host == "node.test" && t.Port == relay.Port);
    }

    [Fact]
    public async Task AnImpostorAfterTheReadSyncsNothingAndTheCheckReportsIt()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        using X509Certificate2 impostorCert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        await using var impostor = new TlsRelay(impostorCert, NodePort());
        await using var front = new SwitchingRelay(IPAddress.Loopback, relay.Port);
        await using var proxy = new TestSocksProxy(new Dictionary<string, string> { ["node.test"] = "127.0.0.1" });
        string address = $"https://node.test:{front.Port}";
        (WalletCredentials wallet, _, string miner) = await NewWalletOnAsync(address);

        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, Options(proxy.Address));
        using MoneroRpcClient client = await backend.StartFromSeedAsync(wallet);
        string session = backend.SessionCertificate?.Fingerprint ?? string.Empty;
        Assert.Equal(NodePin.Of(cert), session);

        // Another certificate answers in the node's place from now on, and the chain grows past what the wallet has.
        front.SwitchTo(impostor.Port);
        await IntegrationEnv.MineAsync(miner, 3);
        ulong tip = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        Exception? refresh = await Record.ExceptionAsync(() => client.RefreshAsync());
        ulong height = (await client.GetHeightAsync()).Height;
        output.WriteLine($"refresh: {refresh?.GetType().Name ?? "no error"}, height {height} of {tip}, impostor handshakes {impostor.Handshakes}");

        Assert.True(tip > 1, "the chain has blocks past its genesis block to sync");
        Assert.True(height < tip, $"nothing synced from the impostor ({height} of {tip})");
        NodeCertificateChangedException changed = await Assert.ThrowsAsync<NodeCertificateChangedException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address, NodeTrust.Pinned(session)));
        Assert.Equal(NodePin.Of(impostorCert), changed.Fingerprint);
    }

    [Fact]
    public async Task ASkippedNodeStartsUncheckedAndSyncs()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        await using var proxy = new TestSocksProxy(new Dictionary<string, string> { ["node.test"] = "127.0.0.1" });
        string address = $"https://node.test:{relay.Port}";
        (WalletCredentials wallet, ulong tip, _) = await NewWalletOnAsync(address);
        wallet.MarkUnchecked(address, skip: true);
        Assert.Equal(NodeTrust.NotChecked, wallet.TrustFor(address));

        await using var backend = new MoneroProcessManager(IntegrationEnv.WalletRpc!, Options(proxy.Address));
        using MoneroRpcClient client = await backend.StartFromSeedAsync(wallet);
        Assert.Null(backend.SessionCertificate);
        Assert.True(backend.PassedAllowAnyCert, "a node the user chose not to check starts as an unpinned node did in 1.0.6");

        await client.RefreshAsync();
        ulong height = (await client.GetHeightAsync()).Height;
        Assert.True(height >= tip, $"the skipped node synced with any certificate ({height} of {tip})");
        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address, NodeTrust.NotChecked);
        Assert.True(probe.Height >= tip, "the program's check accepts the node as the backend does");
    }

    private static int NodePort() =>
        DaemonAddress.TryParse(IntegrationEnv.Daemon, out Uri node) ? node.Port : throw new InvalidOperationException("no node");

    private static IPAddress? OwnNonLoopbackAddress() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
}

/// <summary>Listens on an address of this computer and relays each connection, in both directions, to a port on the
/// loopback address. <see cref="SwitchTo"/> sends later connections to another port and ends the open ones, the way an
/// impostor takes a node's place.</summary>
internal sealed class SwitchingRelay : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _accepting;
    private readonly List<TcpClient> _open = [];
    private int _target;

    public SwitchingRelay(IPAddress listenOn, int targetPort)
    {
        _target = targetPort;
        _listener = new TcpListener(listenOn, 0);
        _listener.Start();
        _accepting = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public void SwitchTo(int targetPort)
    {
        Volatile.Write(ref _target, targetPort);
        lock (_open)
        {
            foreach (TcpClient client in _open)
            {
                client.Dispose();
            }

            _open.Clear();
        }
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient inbound = await _listener.AcceptTcpClientAsync(_stop.Token);
                lock (_open)
                {
                    _open.Add(inbound);
                }

                _ = CarryAsync(inbound, Volatile.Read(ref _target));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // the relay was stopped
        }
    }

    private async Task CarryAsync(TcpClient inbound, int target)
    {
        try
        {
            using (inbound)
            using (var outbound = new TcpClient())
            {
                await outbound.ConnectAsync(IPAddress.Loopback, target, _stop.Token);
                NetworkStream a = inbound.GetStream();
                NetworkStream b = outbound.GetStream();
                await Task.WhenAny(a.CopyToAsync(b, _stop.Token), b.CopyToAsync(a, _stop.Token));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // the connection closed, or was ended by a switch
        }
        finally
        {
            lock (_open)
            {
                _open.Remove(inbound);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _accepting;
        SwitchTo(_target);
        _stop.Dispose();
    }
}
