using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Checks certificate pinning against the real monero-wallet-rpc. A TLS relay in this process stands in front of the
/// node with a self-signed certificate: a wallet pinned to that certificate syncs, directly and through a SOCKS4a proxy
/// without <c>--daemon-ssl-allow-any-cert</c>, and a wallet pinned to another certificate syncs nothing while the
/// program's own check reports the certificate it met.
/// </summary>
public sealed class NodePinChainTests(ITestOutputHelper output)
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

    /// <summary>Makes a wallet on <paramref name="address"/> with <paramref name="pin"/>, then grows the chain past the
    /// wallet's restore height and returns the node's tip. CI starts the chain at its genesis block and the other test
    /// classes mine as they run, so without these blocks a wallet could have nothing to sync, whatever its pin.</summary>
    private static async Task<(WalletCredentials Wallet, ulong Tip)> NewWalletOnAsync(string address, string? pin)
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
        wallet.SetPin(address, pin);
        return (wallet, tip);
    }

    [Fact]
    public async Task PinnedWalletSyncs()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        (WalletCredentials wallet, ulong tip) = await NewWalletOnAsync(relay.Url, NodePin.Of(cert));

        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, Options());
        await svc.OpenAsync(wallet);
        await svc.RefreshAsync();

        ulong height = await svc.GetHeightAsync();
        Assert.True(height >= tip, $"the pinned wallet synced through the relay to the tip ({height} of {tip})");
        Assert.True(relay.Handshakes > 0, "monero-wallet-rpc reached the node over TLS");
        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(relay.Url, null, NodePin.Of(cert));
        Assert.True(probe.Height > 1);
    }

    [Fact]
    public async Task WrongPinSyncsNothingAndTheCheckReportsTheCertificate()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        using X509Certificate2 other = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        (WalletCredentials wallet, ulong tip) = await NewWalletOnAsync(relay.Url, NodePin.Of(other));

        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, Options());
        await svc.OpenAsync(wallet);
        Exception? refresh = await Record.ExceptionAsync(() => svc.RefreshAsync());
        ulong height = await svc.GetHeightAsync();
        output.WriteLine($"refresh: {refresh?.GetType().Name ?? "no error"}, height {height} of {tip}, relay handshakes {relay.Handshakes}");

        Assert.True(tip > 1, "the chain has blocks past its genesis block to sync");
        Assert.True(height <= 1, "nothing synced from a node that shows another certificate");
        NodeCertificateChangedException changed = await Assert.ThrowsAsync<NodeCertificateChangedException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync(relay.Url, null, NodePin.Of(other)));
        Assert.Equal(NodePin.Of(cert), changed.Fingerprint);
    }

    [Fact]
    public async Task PinnedWalletSyncsThroughSocks4aWithoutAllowAnyCert()
    {
        if (Skip()) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        await using var proxy = new TestSocksProxy(new Dictionary<string, string> { ["node.test"] = "127.0.0.1" });
        string address = $"https://node.test:{relay.Port}";
        Assert.DoesNotContain("--daemon-ssl-allow-any-cert",
            MoneroProcessManager.DaemonConnectionArguments(address, proxy.Address, untrustedDaemon: true, NodePin.Of(cert)));
        (WalletCredentials wallet, ulong tip) = await NewWalletOnAsync(address, NodePin.Of(cert));

        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, Options(proxy.Address));
        await svc.OpenAsync(wallet);
        await svc.RefreshAsync();

        ulong height = await svc.GetHeightAsync();
        Assert.True(height >= tip, $"the pinned wallet synced through the proxy to the tip ({height} of {tip})");
        Assert.Contains(proxy.Targets, t => t.Host == "node.test" && t.Port == relay.Port);
        Assert.True(relay.Handshakes > 0);
        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address, NodePin.Of(cert));
        Assert.True(probe.Height > 1);
    }

    /// <summary>SPEC-1.0.9 C1: a live switch to an https:// node is pinned through set_daemon. With another certificate's
    /// pin the wallet syncs nothing from the node; with the node's own pin it syncs to the tip.</summary>
    [Fact]
    public async Task LiveSwitchPinsTheNewNode()
    {
        if (Skip() || !IntegrationEnv.IsRegtest) { return; }

        using X509Certificate2 cert = RelayCertificates.Make("node.test");
        using X509Certificate2 other = RelayCertificates.Make("node.test");
        await using var relay = new TlsRelay(cert, NodePort());
        (WalletCredentials wallet, _) = await NewWalletOnAsync(IntegrationEnv.Daemon!, pin: null);

        await using var svc = new MoneroWalletService(IntegrationEnv.WalletRpc!, Options());
        await svc.OpenAsync(wallet);
        await svc.RefreshAsync();
        ulong before = await svc.GetHeightAsync();

        await svc.SetDaemonPinnedAsync(relay.Url, NodePin.Of(other));
        await IntegrationEnv.MineAsync(await svc.GetPrimaryAddressAsync(), 3);
        ulong tip = await MoneroDiagnostics.ProbeDaemonAsync(IntegrationEnv.Daemon!, null);
        Exception? refused = await Record.ExceptionAsync(() => svc.RefreshAsync());
        ulong afterWrongPin = await svc.GetHeightAsync();
        output.WriteLine($"wrong pin: {refused?.GetType().Name ?? "no error"}, height {afterWrongPin}, before {before}, tip {tip}");
        Assert.True(tip > before);
        Assert.Equal(before, afterWrongPin);

        await svc.SetDaemonPinnedAsync(relay.Url, NodePin.Of(cert));
        await svc.RefreshAsync();
        ulong afterRightPin = await svc.GetHeightAsync();
        Assert.True(afterRightPin >= tip, $"the pinned switch synced to the tip ({afterRightPin} of {tip})");
        Assert.True(relay.Handshakes > 0);
    }

    private static int NodePort() =>
        DaemonAddress.TryParse(IntegrationEnv.Daemon, out Uri node) ? node.Port : throw new InvalidOperationException("no node");
}

/// <summary>Makes self-signed certificates for the relay.</summary>
internal static class RelayCertificates
{
    public static X509Certificate2 Make(string name)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), password: null);
    }
}

/// <summary>Ends TLS on a loopback port with a given certificate and relays each connection to the plain node on
/// 127.0.0.1, the way a reverse proxy serves an https:// node. Counts completed handshakes.</summary>
internal sealed class TlsRelay : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly X509Certificate2 _certificate;
    private readonly int _nodePort;
    private readonly Task _accepting;
    private int _handshakes;

    public TlsRelay(X509Certificate2 certificate, int nodePort)
    {
        _certificate = certificate;
        _nodePort = nodePort;
        _listener.Start();
        _accepting = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public string Url => $"https://127.0.0.1:{Port}";

    public int Handshakes => Volatile.Read(ref _handshakes);

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = Task.Run(() => ServeAsync(client));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // stopped
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                await using var tls = new SslStream(client.GetStream());
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate }, _stop.Token);
                Interlocked.Increment(ref _handshakes);
                using var upstream = new TcpClient();
                await upstream.ConnectAsync(IPAddress.Loopback, _nodePort, _stop.Token);
                NetworkStream node = upstream.GetStream();
                await Task.WhenAny(tls.CopyToAsync(node, _stop.Token), node.CopyToAsync(tls, _stop.Token));
            }
            catch (Exception)
            {
                // a refused handshake or a closed connection ends here; the error type differs between platforms
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try { await _accepting; } catch { /* stopped */ }
        _stop.Dispose();
    }
}
