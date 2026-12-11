using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>NET-2: the program's checks of one https:// node from two wallets, each on its own SOCKS port of the built-in
/// Tor, offer no TLS session from an earlier connection, so the node cannot link the two circuits. Each SOCKS stand-in
/// records the ClientHello that passes through it.</summary>
public sealed class NET2TlsResumeTests
{
    /// <summary>Returns the extension types and lengths of a ClientHello record.</summary>
    private static List<(int Type, int Length)> Extensions(byte[] hello)
    {
        var found = new List<(int, int)>();
        int o = 5 + 4 + 2 + 32;     // record header, handshake header, version, random
        o += 1 + hello[o];           // session id
        o += 2 + ((hello[o] << 8) | hello[o + 1]); // cipher suites
        o += 1 + hello[o];           // compression methods
        int end = o + 2 + ((hello[o] << 8) | hello[o + 1]);
        o += 2;
        while (o + 4 <= end && o + 4 <= hello.Length)
        {
            int type = (hello[o] << 8) | hello[o + 1];
            int length = (hello[o + 2] << 8) | hello[o + 3];
            found.Add((type, length));
            o += 4 + length;
        }

        return found;
    }

    private static (TcpListener Listener, ConcurrentQueue<byte[]> Hellos) StartSocks(int tlsPort, CancellationToken stop)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var hellos = new ConcurrentQueue<byte[]>();
        _ = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    TcpClient c = await listener.AcceptTcpClientAsync(stop);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using (c)
                            {
                                NetworkStream s = c.GetStream();
                                var head = new byte[8];
                                await s.ReadExactlyAsync(head, stop);
                                var one = new byte[1];
                                int zeros = head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0 ? 2 : 1;
                                while (zeros > 0 && await s.ReadAsync(one, stop) == 1)
                                {
                                    if (one[0] == 0)
                                    {
                                        zeros--;
                                    }
                                }

                                using var upstream = new TcpClient();
                                await upstream.ConnectAsync(IPAddress.Loopback, tlsPort, stop);
                                await s.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 }, stop);
                                NetworkStream u = upstream.GetStream();
                                var record = new byte[5];
                                await s.ReadExactlyAsync(record, stop);
                                var rest = new byte[(record[3] << 8) | record[4]];
                                await s.ReadExactlyAsync(rest, stop);
                                byte[] hello = [.. record, .. rest];
                                hellos.Enqueue(hello);
                                await u.WriteAsync(hello, stop);
                                await Task.WhenAny(s.CopyToAsync(u, stop), u.CopyToAsync(s, stop));
                            }
                        }
                        catch
                        {
                            // Closed.
                        }
                    });
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The stand-in is closing.
            }
        });
        return (listener, hellos);
    }

    [Fact]
    public async Task NodeChecksOnTwoWalletPortsOfferNoEarlierSession()
    {
        using var stop = new CancellationTokenSource();
        using RSA key = RSA.Create(2048);
        var req = new CertificateRequest("CN=node.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("node.example");
        req.CertificateExtensions.Add(san.Build());
        using X509Certificate2 made = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20));
        // Loaded from PKCS#12, as TestCertificates.Make does, because a TLS server on Windows cannot use a key that exists
        // only in memory.
        using X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), password: null);
        string pin = NodePin.Of(leaf);

        var tls = new TcpListener(IPAddress.Loopback, 0);
        tls.Start();
        _ = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    TcpClient c = await tls.AcceptTcpClientAsync(stop.Token);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using (c)
                            using (var ssl = new SslStream(c.GetStream()))
                            {
                                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = leaf }, stop.Token);
                                var buffer = new byte[4096];
                                if (await ssl.ReadAsync(buffer, stop.Token) > 0)
                                {
                                    byte[] body = Encoding.ASCII.GetBytes("{\"height\":5,\"nettype\":\"mainnet\"}");
                                    await ssl.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n"), stop.Token);
                                    await ssl.WriteAsync(body, stop.Token);
                                    await ssl.FlushAsync(stop.Token);
                                    await Task.Delay(200, stop.Token); // the session ticket reaches the client
                                }
                            }
                        }
                        catch
                        {
                            // Closed.
                        }
                    });
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The node stand-in is closing.
            }
        });
        int tlsPort = ((IPEndPoint)tls.LocalEndpoint).Port;

        // Two SOCKS ports stand for the ports two wallets get from the built-in Tor.
        (TcpListener walletA, ConcurrentQueue<byte[]> hellosA) = StartSocks(tlsPort, stop.Token);
        (TcpListener walletB, ConcurrentQueue<byte[]> hellosB) = StartSocks(tlsPort, stop.Token);
        string proxyA = "127.0.0.1:" + ((IPEndPoint)walletA.LocalEndpoint).Port;
        string proxyB = "127.0.0.1:" + ((IPEndPoint)walletB.LocalEndpoint).Port;
        try
        {
            for (int i = 0; i < 3; i++)
            {
                DaemonProbe a = await MoneroDiagnostics.ProbeDaemonInfoAsync("https://node.example:443", proxyA, pin);
                Assert.Equal(5UL, a.Height);
                await Task.Delay(300);
            }

            DaemonProbe b = await MoneroDiagnostics.ProbeDaemonInfoAsync("https://node.example:443", proxyB, pin);
            Assert.Equal(5UL, b.Height);
        }
        finally
        {
            stop.Cancel();
            tls.Stop();
            walletA.Stop();
            walletB.Stop();
        }

        byte[][] hellos = [.. hellosA, .. hellosB];
        Assert.Equal(4, hellos.Length);
        foreach (byte[] hello in hellos)
        {
            List<(int Type, int Length)> offered = Extensions(hello);
            Assert.DoesNotContain(offered, e => e.Type == 41);                  // pre_shared_key (TLS 1.3 resumption)
            Assert.DoesNotContain(offered, e => e.Type == 35 && e.Length > 0); // a session ticket (TLS 1.2)
        }
    }
}
