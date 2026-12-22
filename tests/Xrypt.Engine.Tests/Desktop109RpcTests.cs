using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// SPEC-1.0.9 C1 (H1): what set_daemon is told about the new node's certificate. A pinned node is sent its pin and never
/// <c>ssl_allow_any_cert</c>; <c>ssl_allow_any_cert = true</c> goes only to the documented exceptions (a node the user
/// chose not to check, a loopback node, an .onion or .i2p node), the same set the launch path leaves unchecked.
/// </summary>
public sealed class SetDaemonTrustTests
{
    private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static readonly string[] Addresses =
    [
        "https://node.example.org:18089",
        " HTTPS://node.example.org:18089/ ",
        "https://203.0.113.7:18089",
        "https://[2001:db8::7]:18089",
        "https://127.0.0.1:18089",
        "https://localhost:18089",
        "https://[::1]:18089",
        "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089",
        "https://node.b32.i2p:18089",
        "http://node.example.org:18081",
        "http://127.0.0.1:18081",
    ];

    private static readonly NodeTrust[] Trusts = [NodeTrust.Pinned(Pin), NodeTrust.NotChecked, NodeTrust.ReadFirst, default];

    /// <summary>Returns the params object of the request body exactly as the client writes it on the wire.</summary>
    internal static JsonElement Body(string address, NodeTrust trust, bool trusted = false)
    {
        object parameters = MoneroRpcClient.SetDaemonParameters(address, trusted, trust);
        using var writer = new SensitiveWriter();
        MoneroRpcClient.WriteRequest(writer, "1", "set_daemon", parameters);
        using JsonDocument doc = JsonDocument.Parse(writer.WrittenSpan.ToArray());
        return doc.RootElement.GetProperty("params").Clone();
    }

    /// <summary>The expected <c>ssl_allow_any_cert</c> for each address and trust, written out by hand rather than
    /// computed with the product's own helpers, so the invariant test cannot pass by construction: null means the
    /// request is refused and nothing is sent.</summary>
    private static bool? Expected(string address, NodeTrust trust)
    {
        string kind = address.Trim().ToLowerInvariant() switch
        {
            "https://node.example.org:18089" or "https://node.example.org:18089/" or "https://203.0.113.7:18089" or "https://[2001:db8::7]:18089" => "clearnet",
            "https://127.0.0.1:18089" or "https://localhost:18089" or "https://[::1]:18089" => "loopback",
            "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089" or "https://node.b32.i2p:18089" => "overlay",
            "http://node.example.org:18081" or "http://127.0.0.1:18081" => "plain",
            _ => throw new InvalidOperationException("Add " + address + " to the table."),
        };

        return (kind, trust.Kind, trust.Pin) switch
        {
            (_, NodeTrustKind.Pinned, null) => null, // the default value: pinned without a pin
            ("clearnet" or "loopback", NodeTrustKind.Pinned, _) => false,
            ("overlay" or "plain", NodeTrustKind.Pinned, _) => null,
            ("plain", _, _) => false,
            (_, NodeTrustKind.NotChecked, _) => true, // the user's explicit opt-out
            ("clearnet", NodeTrustKind.ReadFirst, _) => null, // a live switch cannot read a certificate first
            ("loopback" or "overlay", NodeTrustKind.ReadFirst, _) => true, // the documented exceptions
            _ => throw new InvalidOperationException($"No expectation for {kind} {trust.Kind}."),
        };
    }

    [Fact]
    public void PinnedNodeIsSentItsPinAndNeverAllowAnyCert()
    {
        JsonElement body = Body("https://node.example.org:18089", NodeTrust.Pinned(Pin));
        Assert.Equal("enabled", body.GetProperty("ssl_support").GetString());
        Assert.False(body.GetProperty("ssl_allow_any_cert").GetBoolean());
        Assert.Equal([Pin], body.GetProperty("ssl_allowed_fingerprints").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal("https://node.example.org:18089", body.GetProperty("address").GetString());
    }

    [Fact]
    public void ClearnetHttpsNeedsAPinOrAnExplicitSkip()
    {
        foreach (string address in new[] { "https://node.example.org:18089", "https://203.0.113.7:18089", " HTTPS://node.example.org:18089 " })
        {
            Assert.Throws<InvalidOperationException>(() => Body(address, NodeTrust.ReadFirst));
            Assert.Throws<ArgumentException>(() => Body(address, default)); // pinned without a pin
        }

        // The explicit opt-out is the one way to reach such a node unchecked.
        Assert.True(Body("https://node.example.org:18089", NodeTrust.NotChecked).GetProperty("ssl_allow_any_cert").GetBoolean());
    }

    [Fact]
    public void APinNeedsANodeThatCanBePinned()
    {
        foreach (string address in new[] { "http://node.example.org:18081", "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", "https://node.b32.i2p:18089" })
        {
            Assert.Throws<ArgumentException>(() => Body(address, NodeTrust.Pinned(Pin)));
        }

        Assert.Throws<ArgumentException>(() => Body("not a url", NodeTrust.NotChecked));
    }

    /// <summary>The invariant of SPEC-1.0.9 C1 and D14: no request body holds <c>ssl_allow_any_cert: true</c> outside the
    /// documented exceptions, and never next to a pin. Mutation: the 1.0.8 rule (true for every https:// node) fails
    /// this.</summary>
    [Fact]
    public void AllowAnyCertOnlyForTheDocumentedExceptions()
    {
        int checkedBodies = 0;
        foreach (string address in Addresses)
        {
            foreach (NodeTrust trust in Trusts)
            {
                bool? expected = Expected(address, trust);
                JsonElement body;
                try
                {
                    body = Body(address, trust);
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
                {
                    Assert.True(expected is null, $"{address} {trust.Kind}: refused, expected {expected}");
                    continue; // refused: nothing is sent
                }

                checkedBodies++;
                bool allowAny = body.GetProperty("ssl_allow_any_cert").GetBoolean();
                bool pinned = body.TryGetProperty("ssl_allowed_fingerprints", out _);
                Assert.False(allowAny && pinned, $"{address} {trust.Kind}: a pin next to allow-any-cert");
                Assert.True(expected == allowAny, $"{address} {trust.Kind}: allow-any-cert {allowAny}, expected {(expected is null ? "a refusal" : expected)}");
                Assert.Equal(address.Trim().StartsWith("https", StringComparison.OrdinalIgnoreCase) ? "enabled" : "autodetect",
                    body.GetProperty("ssl_support").GetString());
            }
        }

        Assert.True(checkedBodies > 10);
    }

    /// <summary>R3: the launch exceptions, written out. <c>--daemon-ssl-allow-any-cert</c> goes only to a launch without a
    /// pin, for an https:// node or under a proxy; a pin always wins and never sits next to it. A helper backend (seed
    /// making, seed and key checks) turns read-first into not-checked and nothing else, so a pinned node stays pinned
    /// for a helper too.</summary>
    [Theory]
    [InlineData("https://node.example.org:18089", null, false, true)]   // a node the user skipped, or a helper's node not pinned yet
    [InlineData("https://node.example.org:18089", null, true, false)]   // pinned
    [InlineData("https://node.example.org:18089", "127.0.0.1:9050", true, false)]
    [InlineData("https://127.0.0.1:18089", null, false, true)]
    [InlineData("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", null, false, true)]
    [InlineData("http://node.example.org:18081", null, false, false)]
    [InlineData("http://node.example.org:18081", "127.0.0.1:9050", false, true)] // wallet2 make_basic needs it under a proxy
    public void AllowAnyCertAtLaunchOnlyForTheDocumentedExceptions(string address, string? proxy, bool pinned, bool allowAny)
    {
        IReadOnlyList<string> arguments = MoneroProcessManager.DaemonConnectionArguments(address, proxy, untrustedDaemon: true, pinned ? Pin : null);
        Assert.Equal(allowAny, arguments.Contains("--daemon-ssl-allow-any-cert"));
        Assert.Equal(pinned, arguments.Contains("--daemon-ssl-allowed-fingerprints"));
    }

    [Fact]
    public void AHelperOnlySkipsTheFirstReadNeverAPin()
    {
        Assert.Equal(NodeTrustKind.NotChecked, MoneroProcessManager.LaunchTrust(isHelper: true, NodeTrust.ReadFirst).Kind);
        Assert.Equal(NodeTrust.Pinned(Pin), MoneroProcessManager.LaunchTrust(isHelper: true, NodeTrust.Pinned(Pin)));
        Assert.Equal(NodeTrustKind.NotChecked, MoneroProcessManager.LaunchTrust(isHelper: true, NodeTrust.NotChecked).Kind);
        Assert.Equal(NodeTrustKind.ReadFirst, MoneroProcessManager.LaunchTrust(isHelper: false, NodeTrust.ReadFirst).Kind);
    }

    [Fact]
    public async Task TheUncheckedSwitchNeedsTheWalletsOwnOptOut()
    {
        const string node = "https://node.example.org:18089";
        var secrets = new Xrypt.Engine.Vault.WalletCredentials { DaemonAddress = node };
        var service = new MoneroWalletService(Path.Combine(Path.GetTempPath(), "no-such-wallet-rpc"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SetDaemonWithoutCertificateCheckAsync(secrets, node));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SetDaemonWithoutCertificateCheckAsync(secrets, "https://other.example.org:18089"));

        secrets.MarkUnchecked(node, skip: true);
        MoneroWalletService.RequireCertificateOptOut(secrets, node);
        MoneroWalletService.RequireCertificateOptOut(secrets, " HTTPS://node.example.org:18089 ");
        Assert.Throws<InvalidOperationException>(() => MoneroWalletService.RequireCertificateOptOut(secrets, "https://other.example.org:18089"));
        // The documented exceptions switch as before without any opt-out: they are never read first, so a failover to an
        // http://, loopback, .onion or .i2p backup is not refused (only clearnet https needs the user's choice).
        var plain = new Xrypt.Engine.Vault.WalletCredentials { DaemonAddress = "http://start.example.org:38081" };
        foreach (string exception in new[]
                 {
                     "http://node.example.org:18081", "https://127.0.0.1:18089", "https://localhost:18089",
                     "https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", "https://node.b32.i2p:18089",
                 })
        {
            MoneroWalletService.RequireCertificateOptOut(plain, exception);
        }

        Assert.Throws<InvalidOperationException>(() => MoneroWalletService.RequireCertificateOptOut(plain, "https://203.0.113.7:18089"));
        Assert.False(typeof(MoneroWalletService).GetMethods().Any(m => m.Name == nameof(MoneroWalletService.SetDaemonWithoutCertificateCheckAsync)
            && m.GetParameters()[0].ParameterType == typeof(string)), "an overload that takes the address alone is back");
    }

    [Fact]
    public async Task PublicSwitchRefusesAClearnetHttpsNodeWithoutTrust()
    {
        using var rpc = new MoneroRpcClient(new Uri("http://127.0.0.1:1/"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => rpc.SetDaemonAsync("https://node.example.org:18089", trusted: false));
        await Assert.ThrowsAsync<InvalidOperationException>(() => rpc.SetDaemonAsync("https://node.example.org:18089", false, NodeTrust.ReadFirst));
    }
}

/// <summary>
/// SPEC-1.0.9 C7 (H3): the wallet-rpc child serves its RPC over TLS with a certificate made for the session, and the
/// session client accepts that certificate alone, so a process that took the port gets a handshake and no request.
/// </summary>
public sealed class SessionTlsTests
{
    private const string Body = "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"version\":65568}}";

    [Fact]
    public void SessionCertificateIsAUsableKeyPairWithItsPin()
    {
        (byte[] key, byte[] certificate, string pin) = MoneroProcessManager.NewSessionCertificate();
        string keyText = Encoding.ASCII.GetString(key);
        string certificateText = Encoding.ASCII.GetString(certificate);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", keyText, StringComparison.Ordinal);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", certificateText, StringComparison.Ordinal);
        using X509Certificate2 loaded = X509Certificate2.CreateFromPem(certificateText, keyText);
        Assert.True(loaded.HasPrivateKey);
        Assert.True(NodePin.IsPin(pin));
        Assert.Equal(pin, NodePin.Of(loaded));
        CryptographicOperations.ZeroMemory(key);

        (_, _, string another) = MoneroProcessManager.NewSessionCertificate();
        Assert.NotEqual(pin, another); // a new key for every session
    }

    [Fact]
    public void AServerPinNeedsHttps()
    {
        string pin = new('a', 64);
        Assert.Throws<ArgumentException>(() => new MoneroRpcClient(new Uri("http://127.0.0.1:1/"), (NetworkCredential?)null, pin));
        Assert.Throws<ArgumentException>(() => new MoneroRpcClient(new Uri("https://127.0.0.1:1/"), (NetworkCredential?)null, "AA"));
    }

    [Fact]
    public async Task ThePinnedServerAnswers()
    {
        using X509Certificate2 session = Certificate();
        await using var server = new OneShotTlsServer(session);
        using var client = new MoneroRpcClient(new Uri($"https://127.0.0.1:{server.Port}/"), (NetworkCredential?)null, NodePin.Of(session));
        Assert.Equal(65568u, (await client.GetVersionAsync()).Version);
        Assert.False(client.ServerCertificateRefused);
        Assert.Contains("get_version", await server.Received, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnotherCertificateIsRefusedBeforeAnyRequest()
    {
        using X509Certificate2 session = Certificate();
        using X509Certificate2 squatter = Certificate();
        await using var server = new OneShotTlsServer(squatter);
        using var client = new MoneroRpcClient(new Uri($"https://127.0.0.1:{server.Port}/"), new NetworkCredential("u", "p"), NodePin.Of(session));
        await Assert.ThrowsAsync<HttpRequestException>(() => client.CallAsync<JsonElement>("query_key", new { key_type = "mnemonic" }));
        Assert.True(client.ServerCertificateRefused);
        string received = await server.Received;
        Assert.DoesNotContain("query_key", received, StringComparison.Ordinal);
        Assert.DoesNotContain("json_rpc", received, StringComparison.Ordinal);
    }

    /// <summary>Makes a certificate the way a session does, loaded so that the platform's TLS server can use its key.</summary>
    private static X509Certificate2 Certificate()
    {
        (byte[] key, byte[] certificate, _) = MoneroProcessManager.NewSessionCertificate();
        using X509Certificate2 pem = X509Certificate2.CreateFromPem(Encoding.ASCII.GetString(certificate), Encoding.ASCII.GetString(key));
        CryptographicOperations.ZeroMemory(key);
        return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), password: null);
    }

    /// <summary>Ends TLS on a loopback port with a given certificate, records what one connection sends after the
    /// handshake and answers one JSON-RPC result.</summary>
    private sealed class OneShotTlsServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(30));

        public OneShotTlsServer(X509Certificate2 certificate)
        {
            _listener.Start();
            Received = ServeAsync(certificate);
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        /// <summary>Gets what arrived after the handshake (empty when the client refused the certificate).</summary>
        public Task<string> Received { get; }

        private async Task<string> ServeAsync(X509Certificate2 certificate)
        {
            var seen = new StringBuilder();
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                await using var tls = new SslStream(client.GetStream());
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, _stop.Token);
                var buffer = new byte[16_384];
                while (!seen.ToString().Contains("\r\n\r\n", StringComparison.Ordinal) || !seen.ToString().TrimEnd().EndsWith('}'))
                {
                    int n = await tls.ReadAsync(buffer, _stop.Token);
                    if (n == 0)
                    {
                        break;
                    }

                    seen.Append(Encoding.UTF8.GetString(buffer, 0, n));
                }

                await tls.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Body.Length}\r\nConnection: close\r\n\r\n{Body}"), _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or AuthenticationException or OperationCanceledException or SocketException)
            {
                // the client refused the certificate or closed the connection
            }

            return seen.ToString();
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            _listener.Stop();
            try { await Received; } catch { /* stopped */ }
            _stop.Dispose();
        }
    }
}

/// <summary>SPEC-1.0.9 D7: rescan_spent goes only to a listener whose program is monerod.</summary>
public sealed class OwnNodeProgramTests
{
    [Fact]
    public void OnlyAProgramNamedMonerodCounts()
    {
        string own = OperatingSystem.IsWindows() ? @"C:\Monero\monerod.exe" : "/opt/monero/monerod";
        Assert.True(MoneroDiagnostics.IsMonerodProgram(own));
        Assert.False(MoneroDiagnostics.IsMonerodProgram(null));
        Assert.False(MoneroDiagnostics.IsMonerodProgram(""));
        Assert.False(MoneroDiagnostics.IsMonerodProgram(OperatingSystem.IsWindows() ? @"C:\x\monero-wallet-rpc.exe" : "/usr/bin/python3"));
        Assert.False(MoneroDiagnostics.IsMonerodProgram(OperatingSystem.IsWindows() ? @"C:\x\monerod.exe.bat" : "/opt/monerod/node"));
        Assert.False(MoneroDiagnostics.IsMonerodProgram(OperatingSystem.IsWindows() ? @"C:\x\notmonerod.exe" : "/opt/monero/monerod-fake"));
    }

    [Fact]
    public void AListenerOfTheOwnAccountThatIsNotMonerodIsRefused()
    {
        // This test process holds the port: it is the user's own account (so the 1.0.8 rule would allow rescan_spent),
        // but its program is the test host, not monerod.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            string node = $"http://127.0.0.1:{port}";
            Assert.Equal(PortOwnerCheck.IsSupported, MoneroDiagnostics.IsOwnLocalNode(node));
            if (PortOwnerCheck.IsSupported)
            {
                Assert.Contains(Environment.ProcessId, PortOwnerCheck.ListenerProcessIds(port) ?? []);
            }

            Assert.Null(MoneroDiagnostics.OwnLocalNodeProgram(node));
        }
        finally
        {
            listener.Stop();
        }

        Assert.Null(MoneroDiagnostics.OwnLocalNodeProgram("http://node.example.org:18081"));
        Assert.Null(MoneroDiagnostics.OwnLocalNodeProgram(null));
    }
}

/// <summary>R4 and R5: the Linux list of processes that hold the listening sockets of a port, from fixture rows.</summary>
public sealed class PortHoldersTests
{
    private static (int, IReadOnlyList<string>) Process(int pid, params string[] fds) => (pid, fds);

    [Fact]
    public void ASocketSharedByTwoProcessesNamesBoth()
    {
        // A forked child keeps the parent's listening socket: both hold it, and the later one must not be missed.
        List<int>? holders = PortOwnerCheck.HoldersOf(["4711"],
        [
            Process(10, "/dev/null", "socket:[4711]"),
            Process(20, "pipe:[1]"),
            Process(30, "socket:[4711]"),
        ]);
        Assert.Equal([10, 30], holders);
    }

    [Fact]
    public void EveryHolderOfEverySocketIsListed()
    {
        List<int>? holders = PortOwnerCheck.HoldersOf(["1", "2"],
        [
            Process(5, "socket:[1]"),
            Process(6, "socket:[2]"),
            Process(7, "socket:[2]", "socket:[1]"),
        ]);
        Assert.Equal([5, 6, 7], holders);
    }

    [Fact]
    public void ASocketNoReadableProcessHoldsIsUnknown()
    {
        // Another account's listener: its process cannot be read, so the socket has no named holder.
        Assert.Null(PortOwnerCheck.HoldersOf(["99"], [Process(5, "socket:[1]"), Process(6)]));
        Assert.Null(PortOwnerCheck.HoldersOf(["1", "99"], [Process(5, "socket:[1]")]));
    }

    [Fact]
    public void NothingListeningIsAnEmptyList()
    {
        Assert.Equal([], PortOwnerCheck.HoldersOf([], [Process(5, "socket:[1]")]));
        Assert.Equal([], PortOwnerCheck.HoldersOf([], []));
    }

    [Fact]
    public void OnlySocketTargetsCount()
    {
        Assert.Null(PortOwnerCheck.HoldersOf(["4711"], [Process(5, "/tmp/socket:[4711]", "socket:[4711", "anon_inode:[4711]")]));
    }
}

/// <summary>R7: a reply of <c>{}</c> parses to empty strings. For a prepared send, a prepared sweep and a broadcast that
/// would read as success with no txid or proof key, so the service refuses it instead.</summary>
public sealed class EmptyReplyTests
{
    private static readonly string Address = new('4', 95);

    /// <summary>Answers every JSON-RPC call with <paramref name="result"/> as its result, over plain HTTP on loopback.</summary>
    private sealed class OneAnswer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();

        public OneAnswer(string result)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/");
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        using TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                        NetworkStream stream = client.GetStream();
                        var head = new List<byte>();
                        var one = new byte[1];
                        while (!(head.Count >= 4 && head[^4] == '\r' && head[^3] == '\n' && head[^2] == '\r' && head[^1] == '\n'))
                        {
                            if (await stream.ReadAsync(one, _cts.Token) == 0)
                            {
                                break;
                            }

                            head.Add(one[0]);
                        }

                        string length = Encoding.ASCII.GetString(head.ToArray()).Split("\r\n")
                            .FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))?["Content-Length:".Length..].Trim() ?? "0";
                        var request = new byte[int.Parse(length, System.Globalization.CultureInfo.InvariantCulture)];
                        await stream.ReadExactlyAsync(request, _cts.Token);

                        // The address is checked before the call under test.
                        string answer = Encoding.UTF8.GetString(request).Contains("\"validate_address\"", StringComparison.Ordinal) ? "{\"valid\":true}" : result;
                        string body = "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":" + answer + "}";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"), _cts.Token);
                    }
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException or IOException)
                {
                    // the test is over
                }
            });
        }

        public Uri Endpoint { get; }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
        }
    }

    private static async Task<Exception?> Run(string result, Func<MoneroWalletService, Task> call)
    {
        using var server = new OneAnswer(result);
        using var rpc = new MoneroRpcClient(server.Endpoint);
        await using var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);
        return await Record.ExceptionAsync(() => call(wallet));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"tx_metadata\":\"m\",\"fee\":1}")]
    [InlineData("{\"tx_metadata\":\"m\",\"tx_hash\":\"aa\",\"fee\":1}")]
    [InlineData("{\"tx_metadata\":\"m\",\"tx_key\":\"bb\",\"fee\":1}")]
    public async Task APreparedSendWithoutItsHashOrKeyIsRefused(string reply) =>
        Assert.IsType<InvalidOperationException>(await Run(reply, w => w.PrepareSendAsync(Address, 1m, 0)));

    [Fact]
    public async Task ACompletePreparedSendIsAccepted() =>
        Assert.Null(await Run("{\"tx_metadata\":\"m\",\"tx_hash\":\"aa\",\"tx_key\":\"bb\",\"fee\":1}", w => w.PrepareSendAsync(Address, 1m, 0)));

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"tx_hash\":\"\"}")]
    public async Task ABroadcastWithoutAHashIsNotASuccess(string reply) =>
        Assert.IsType<InvalidOperationException>(await Run(reply, w => w.RelaySendAsync("metadata")));

    [Fact]
    public async Task ABroadcastWithAHashReturnsIt()
    {
        using var server = new OneAnswer("{\"tx_hash\":\"cc\"}");
        using var rpc = new MoneroRpcClient(server.Endpoint);
        await using var wallet = new MoneroWalletService("unused");
        wallet.AttachRpcForTesting(rpc);
        Assert.Equal("cc", await wallet.RelaySendAsync("metadata"));
    }

    [Theory]
    [InlineData("{\"tx_metadata_list\":[\"m\"],\"amount_list\":[1],\"fee_list\":[1]}")]
    [InlineData("{\"tx_metadata_list\":[\"m\"],\"amount_list\":[1],\"fee_list\":[1],\"tx_hash_list\":[\"aa\"]}")]
    [InlineData("{\"tx_metadata_list\":[\"m\"],\"amount_list\":[1],\"fee_list\":[1],\"tx_hash_list\":[\"\"],\"tx_key_list\":[\"bb\"]}")]
    [InlineData("{\"tx_metadata_list\":[\"m\"],\"amount_list\":[1],\"fee_list\":[1],\"tx_hash_list\":[\"aa\"],\"tx_key_list\":[\"\"]}")]
    public async Task APreparedSweepWithoutItsHashesOrKeysIsRefused(string reply) =>
        Assert.IsType<InvalidOperationException>(await Run(reply, w => w.PrepareSweepAllAsync(Address, 0)));
}
