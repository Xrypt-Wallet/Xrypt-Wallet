using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xrypt.Engine.Pricing;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>NET-1: whoever answers the TLS handshake of one of the program's own requests (a node, or anyone in its place
/// behind Tor or the proxy) shows a leaf certificate without its issuer and names an http address for that issuer. The
/// chain is then built without downloading anything, so no connection goes to that address outside the SOCKS route.
/// The rig records every connection to that address after its warm-up, and every destination asked of the SOCKS proxy.</summary>
public sealed class NET1CertificateDownloadTests
{
    private sealed class Rig : IDisposable
    {
        private readonly TcpListener _issuer = new(IPAddress.Loopback, 0);
        private readonly TcpListener _tls = new(IPAddress.Loopback, 0);
        private readonly TcpListener _socks = new(IPAddress.Loopback, 0);
        private readonly byte[] _caDer;
        private readonly CancellationTokenSource _stop = new();
        private volatile bool _warm;

        public Rig()
        {
            _issuer.Start();
            _tls.Start();
            _socks.Start();
            int issuerPort = ((IPEndPoint)_issuer.LocalEndpoint).Port;

            using RSA caKey = RSA.Create(2048);
            var caReq = new CertificateRequest("CN=Review Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using X509Certificate2 ca = caReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(30));
            _caDer = ca.Export(X509ContentType.Cert);

            using RSA leafKey = RSA.Create(2048);
            var leafReq = new CertificateRequest("CN=node.example", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("node.example");
            san.AddDnsName("api.coingecko.com");
            leafReq.CertificateExtensions.Add(san.Build());
            leafReq.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
                Array.Empty<string>(), new[] { $"http://127.0.0.1:{issuerPort}/issuer.cer" }, false));
            using X509Certificate2 issued = leafReq.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20), new byte[] { 1, 2, 3, 4 });
            using X509Certificate2 withKey = issued.CopyWithPrivateKey(leafKey);
            // Loaded from PKCS#12, as TestCertificates.Make does, because a TLS server on Windows cannot use a key that
            // exists only in memory.
            Leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), password: null);

            _ = Task.Run(IssuerLoop);
            _ = Task.Run(TlsLoop);
            _ = Task.Run(SocksLoop);

            // The TLS server on Windows (SChannel) fetches the issuer the leaf names the first time it uses the
            // certificate, and would then send it with the leaf. One handshake here, while the issuer address answers with
            // nothing usable, settles that: the server then sends only the leaf, and every request recorded is the client's.
            WarmUp();
            _warm = true;
        }

        private void WarmUp()
        {
            using var client = new TcpClient();
            client.Connect(IPAddress.Loopback, ((IPEndPoint)_tls.LocalEndpoint).Port);
            using var ssl = new SslStream(client.GetStream());
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "node.example",
                AllowTlsResume = false,
                CertificateChainPolicy = new X509ChainPolicy { DisableCertificateDownloads = true, RevocationMode = X509RevocationMode.NoCheck },
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            });
        }

        public X509Certificate2 Leaf { get; }

        public ConcurrentQueue<string> IssuerRequests { get; } = new();

        public ConcurrentQueue<string> SocksTargets { get; } = new();

        public string SocksAddress => "127.0.0.1:" + ((IPEndPoint)_socks.LocalEndpoint).Port;

        private async Task IssuerLoop()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    using TcpClient c = await _issuer.AcceptTcpClientAsync(_stop.Token);
                    var buffer = new byte[2048];
                    NetworkStream s = c.GetStream();
                    int n = await s.ReadAsync(buffer, _stop.Token);
                    // Before the warm-up ends only the TLS server asks, and it gets nothing it can use.
                    byte[] body = _warm ? _caDer : [];
                    if (_warm)
                    {
                        IssuerRequests.Enqueue(Encoding.ASCII.GetString(buffer, 0, n).Split('\r')[0]);
                    }

                    string head = $"HTTP/1.1 200 OK\r\nContent-Type: application/pkix-cert\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                    await s.WriteAsync(Encoding.ASCII.GetBytes(head), _stop.Token);
                    await s.WriteAsync(body, _stop.Token);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
            {
                // The rig is closing.
            }
        }

        private async Task TlsLoop()
        {
            // Only the leaf is sent, as any server, or anyone answering in its place, may choose to do.
            SslStreamCertificateContext context = SslStreamCertificateContext.Create(Leaf, additionalCertificates: null, offline: true);
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient c = await _tls.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using (c)
                            using (var ssl = new SslStream(c.GetStream()))
                            {
                                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = context }, _stop.Token);
                                var buffer = new byte[4096];
                                if (await ssl.ReadAsync(buffer, _stop.Token) > 0)
                                {
                                    byte[] body = Encoding.ASCII.GetBytes("{\"height\":5,\"nettype\":\"mainnet\"}");
                                    await ssl.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), _stop.Token);
                                    await ssl.WriteAsync(body, _stop.Token);
                                }
                            }
                        }
                        catch
                        {
                            // The client refused the certificate.
                        }
                    });
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The rig is closing.
            }
        }

        private async Task SocksLoop()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient c = await _socks.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(() => RelayAsync(c));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The rig is closing.
            }
        }

        /// <summary>Answers one SOCKS4a request and relays it to the TLS listener, whatever host it names.</summary>
        private async Task RelayAsync(TcpClient c)
        {
            try
            {
                using (c)
                {
                    NetworkStream s = c.GetStream();
                    var head = new byte[8];
                    await s.ReadExactlyAsync(head, _stop.Token);
                    int port = (head[2] << 8) | head[3];
                    async Task<string> ReadZ()
                    {
                        var sb = new StringBuilder();
                        var one = new byte[1];
                        while (await s.ReadAsync(one, _stop.Token) == 1 && one[0] != 0)
                        {
                            sb.Append((char)one[0]);
                        }

                        return sb.ToString();
                    }

                    _ = await ReadZ(); // user id
                    string host = head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0
                        ? await ReadZ()
                        : new IPAddress(head.AsSpan(4, 4)).ToString();
                    SocksTargets.Enqueue($"{host}:{port}");
                    using var upstream = new TcpClient();
                    await upstream.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)_tls.LocalEndpoint).Port, _stop.Token);
                    await s.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 }, _stop.Token);
                    NetworkStream u = upstream.GetStream();
                    await Task.WhenAny(s.CopyToAsync(u, _stop.Token), u.CopyToAsync(s, _stop.Token));
                }
            }
            catch
            {
                // Closed.
            }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _issuer.Stop();
            _tls.Stop();
            _socks.Stop();
            Leaf.Dispose();
            _stop.Dispose();
        }
    }

    [Fact]
    public async Task UnpinnedNodeCheckDownloadsNothingAndFailsClosed()
    {
        using var rig = new Rig();
        Exception? seen = await Record.ExceptionAsync(() =>
            MoneroDiagnostics.ProbeDaemonInfoAsync("https://node.example:443", rig.SocksAddress));

        Assert.Contains("node.example:443", rig.SocksTargets);
        Assert.Empty(rig.IssuerRequests);
        Assert.True(seen is not null && MoneroDiagnostics.IsUnverifiedTls(seen), seen?.ToString()); // the chain stays incomplete
    }

    [Fact]
    public async Task PinnedNodeCheckDownloadsNothing()
    {
        using var rig = new Rig();
        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync("https://node.example:443", rig.SocksAddress, NodePin.Of(rig.Leaf));

        Assert.Equal(5UL, probe.Height); // the pin alone decides, as before
        Assert.Contains("node.example:443", rig.SocksTargets);
        Assert.Empty(rig.IssuerRequests);
    }

    [Fact]
    public async Task ReadingACertificateToPinDownloadsNothing()
    {
        using var rig = new Rig();
        NodeCertificate shown = await MoneroDiagnostics.ReadCertificateAsync("https://node.example:443", rig.SocksAddress);

        Assert.Equal(NodePin.Of(rig.Leaf), shown.Fingerprint);
        Assert.Contains("node.example:443", rig.SocksTargets);
        Assert.Empty(rig.IssuerRequests);
    }

    [Fact]
    public async Task RateRequestDownloadsNothing()
    {
        using var rig = new Rig();
        _ = await Record.ExceptionAsync(() =>
            new RateFetcher().FetchAsync(new CoinGeckoAdapter(), "USD", rig.SocksAddress, CancellationToken.None));

        Assert.Contains("api.coingecko.com:443", rig.SocksTargets);
        Assert.Empty(rig.IssuerRequests);
    }

    [Fact]
    public void InstallerHandlerDownloadsNoCertificateAndResumesNoSession()
    {
        using SocketsHttpHandler handler = WalletRpcInstaller.CreateHandler("127.0.0.1:9050");

        X509ChainPolicy? policy = handler.SslOptions.CertificateChainPolicy;
        Assert.NotNull(policy);
        Assert.True(policy.DisableCertificateDownloads);
        Assert.Equal(X509RevocationMode.NoCheck, policy.RevocationMode);
        Assert.Equal(X509ChainTrustMode.System, policy.TrustMode);
        Assert.False(handler.SslOptions.AllowTlsResume);
    }
}
