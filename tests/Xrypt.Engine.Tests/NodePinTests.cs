using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks how a certificate fingerprint is read, shown and compared (<see cref="NodePin"/>).</summary>
public sealed class NodePinFormTests
{
    private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    [Theory]
    [InlineData(Pin)]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF")]
    [InlineData("0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef")]
    [InlineData("sha256 Fingerprint=01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF\n")]
    [InlineData("  0123456789abcdef0123456789abcdef\r\n0123456789abcdef0123456789abcdef  ")]
    public void FingerprintIsReadInEveryCommonForm(string typed)
    {
        Assert.True(NodePin.TryParse(typed, out string pin));
        Assert.Equal(Pin, pin);
        Assert.True(NodePin.IsPin(pin));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")] // 63 digits
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0")] // 65 digits
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg")] // not hex
    [InlineData("0123456789abcdef-0123456789abcdef-0123456789abcdef-0123456789abcdef")]
    [InlineData("0123456789abcdef0123456789abcdef")] // a SHA-1 length is refused too
    public void AnythingElseIsRefused(string? typed)
    {
        Assert.False(NodePin.TryParse(typed, out string pin));
        Assert.Equal(string.Empty, pin);
    }

    [Theory]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("01:23")]
    [InlineData(null)]
    public void OnlyTheStoredFormIsAPin(string? value) => Assert.False(NodePin.IsPin(value));

    [Theory]
    [InlineData("https://node.example.org:18089", true)]
    [InlineData("https://127.0.0.1:18089", true)]
    [InlineData("http://node.example.org:18089", false)]
    [InlineData("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", false)]
    [InlineData("https://node.example.i2p:18089", false)]
    [InlineData("https://node.example.org:18089@127.0.0.1:1", false)]
    [InlineData("", false)]
    public void OnlyAClearnetHttpsNodeCanBePinned(string address, bool expected) =>
        Assert.Equal(expected, NodePin.CanPin(address));

    [Fact]
    public void PinIsShownInSixteenGroupsOfFour() =>
        Assert.Equal("0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef", NodePin.Grouped(Pin));

    [Fact]
    public void PinIsTheSha256OfTheDerCertificate()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(cert.RawData)), NodePin.Of(cert));
        Assert.Equal(Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA256)), NodePin.Of(cert));
    }
}

/// <summary>Checks the wallet-rpc launch options of a pinned node: the pin with TLS enforced, never together with the
/// flag that switches verification off, through a proxy as well.</summary>
public sealed class NodePinArgumentsTests
{
    private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static string Joined(string address, string? proxy, string? pin) =>
        string.Join(' ', MoneroProcessManager.DaemonConnectionArguments(address, proxy, untrustedDaemon: true, pin));

    [Fact]
    public void PinnedDirectNodeGetsThePinAndNoAllowAnyCert() =>
        Assert.Equal($"--daemon-address https://node.example.org:18089 --daemon-ssl enabled --daemon-ssl-allowed-fingerprints {Pin} --untrusted-daemon",
            Joined("https://node.example.org:18089", null, Pin));

    [Fact]
    public void PinnedNodeThroughAProxyGetsThePinAndNoAllowAnyCert() =>
        Assert.Equal($"--daemon-address https://node.example.org:18089 --daemon-ssl enabled --daemon-ssl-allowed-fingerprints {Pin} --proxy 127.0.0.1:9050 --untrusted-daemon",
            Joined("https://node.example.org:18089", "127.0.0.1:9050", Pin));

    [Theory]
    [InlineData(null)]
    [InlineData("127.0.0.1:9050")]
    public void UnpinnedNodeIsUnchanged(string? proxy) =>
        Assert.Equal(
            string.Join(' ', MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", proxy, untrustedDaemon: true)),
            Joined("https://node.example.org:18089", proxy, null));

    [Theory]
    [InlineData(null)]
    [InlineData("127.0.0.1:9050")]
    public void APinNeverComesWithAllowAnyCert(string? proxy)
    {
        IReadOnlyList<string> arguments = MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", proxy, untrustedDaemon: true, Pin);
        Assert.DoesNotContain("--daemon-ssl-allow-any-cert", arguments);
        Assert.Equal(1, arguments.Count(a => a == "--daemon-ssl-allowed-fingerprints"));
        Assert.Equal("enabled", arguments[arguments.ToList().IndexOf("--daemon-ssl") + 1]);
    }

    [Theory]
    [InlineData("http://node.example.org:18081", Pin)]
    [InlineData("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", Pin)]
    [InlineData("https://node.example.org:18089", "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("https://node.example.org:18089", "01:23")]
    [InlineData("https://node.example.org:18089", "")]
    public void APinThatCannotApplyThrowsInsteadOfFallingBack(string address, string pin) =>
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.DaemonConnectionArguments(address, null, untrustedDaemon: true, pin));

    [Fact]
    public void PinIsWrittenAsAConfigLine()
    {
        string lines = Encoding.ASCII.GetString(MoneroProcessManager.ConfigFileLines(
            MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", "127.0.0.1:9050", untrustedDaemon: true, Pin)));
        Assert.Contains($"\ndaemon-ssl-allowed-fingerprints={Pin}\n", lines, StringComparison.Ordinal);
        Assert.Contains("\ndaemon-ssl=enabled\n", lines, StringComparison.Ordinal);
        Assert.DoesNotContain("allow-any-cert", lines, StringComparison.Ordinal);
    }
}

/// <summary>Checks that pins are kept in the vault in a field every slot writes, follow their nodes, and leave with
/// them.</summary>
public sealed class NodePinPayloadTests
{
    private const string PinA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string PinB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string Https1 = "https://one.example.org:18089";
    private const string Https2 = "https://two.example.org:18089";
    private const string Http3 = "http://three.example.org:18081";
    private const string Https4 = "https://four.example.org:18089";

    [Fact]
    public void PinsSurviveRoundTrip()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", DaemonAddress = Https1, BackupNodes = { Https2, Http3 } };
        wallet.SetPin(Https1, PinA);
        wallet.SetPin(Https2, PinB);

        WalletCredentials back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0];

        Assert.Equal(PinA, back.PinFor(Https1));
        Assert.Equal(PinB, back.PinFor(Https2));
        Assert.Null(back.PinFor(Http3));
        Assert.Equal(2, back.NodePins.Count);
    }

    [Fact]
    public void PinsFieldIsWrittenWhenEmptyInEverySlot()
    {
        string plain = Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(new WalletCredentials { Mnemonic = "w" })));
        var pinned = new WalletCredentials { Mnemonic = "w", DaemonAddress = Https1 };
        pinned.SetPin(Https1, PinA);
        string withPin = Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(pinned)));

        Assert.Contains("\"pins\":{}", plain, StringComparison.Ordinal);
        Assert.Contains($"\"pins\":{{\"{Https1}\":\"{PinA}\"}}", withPin, StringComparison.Ordinal);
        Assert.Equal(FieldNames(plain), FieldNames(withPin)); // a pinned slot and a plain one have the same fields
    }

    [Fact]
    public void PayloadWithoutThePinsFieldReadsAsNoPins()
    {
        byte[] old = Encoding.UTF8.GetBytes(
            "{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + Https1 +
            "\",\"nodes\":[],\"frozen\":[],\"payments\":{}}],\"contacts\":[]}");

        WalletCredentials w = SlotContent.Deserialize(old, out _).Wallets[0];

        Assert.Empty(w.NodePins);
        Assert.Null(w.PinFor(Https1));
    }

    [Fact]
    public void UnusablePinsAreDroppedOnRead()
    {
        string junk = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + Https1 +
                      "\",\"nodes\":[\"" + Https2 + "\",\"" + Http3 + "\"],\"pins\":{" +
                      $"\"{Https1}\":\"{PinA.ToUpperInvariant()}\"," + // not the stored form
                      $"\"{Https2}\":\"{PinB}\"," +
                      $"\"{Http3}\":\"{PinA}\"," + // an http:// node cannot be pinned
                      $"\"{Https4}\":\"{PinA}\"," + // not a node of this wallet
                      "\"" + Https2 + "/\":null}}],\"contacts\":[]}";

        WalletCredentials w = SlotContent.Deserialize(Encoding.UTF8.GetBytes(junk), out _).Wallets[0];

        Assert.Null(w.PinFor(Https1));
        Assert.Equal(PinB, w.PinFor(Https2));
        Assert.Null(w.PinFor(Http3));
        Assert.Equal(new[] { Https2 }, w.NodePins.Keys);
    }

    [Fact]
    public void PinsFollowTheirNodesAndLeaveWithThem()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1, BackupNodes = { Https2, Http3 } };
        wallet.SetPin(Https1, PinA);
        wallet.SetPin(Https2, PinB);

        wallet.UseBackupNode(0); // the rotation keeps every node, and so every pin
        Assert.Equal(Https2, wallet.DaemonAddress);
        Assert.Equal(PinB, wallet.PinFor(wallet.DaemonAddress));
        Assert.Equal(PinA, wallet.PinFor(Https1));

        wallet.UseNode(Https1.ToUpperInvariant() + "/"); // a backup chosen by hand trades places, pins included
        Assert.Equal(PinA, wallet.PinFor(wallet.DaemonAddress));
        Assert.Equal(PinB, wallet.PinFor(Https2));

        wallet.UseNode(Https4); // an address outside the list replaces the node, whose pin goes with it
        Assert.Null(wallet.PinFor(Https1));
        Assert.DoesNotContain(wallet.NodePins.Keys, k => WalletCredentials.SameNode(k, Https1));
        Assert.Equal(PinB, wallet.PinFor(Https2));

        wallet.BackupNodes.Remove(Https2);
        wallet.DropOrphanPins(); // a removed backup takes its pin with it
        Assert.Empty(wallet.NodePins);
    }

    [Fact]
    public void APinCountsOnlyForTheWalletsOwnNodes()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1 };
        wallet.NodePins[Https4] = PinA; // left over in memory, outside the wallet's nodes
        Assert.Null(wallet.PinFor(Https4));
        Assert.Empty(SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0].NodePins);
    }

    [Fact]
    public void SetPinReplacesAnyFormOfTheSameNodeAndRefusesWhatCannotApply()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1 };
        wallet.SetPin(Https1 + "/", PinA);
        wallet.SetPin(Https1.ToUpperInvariant(), PinB);
        Assert.Equal(PinB, wallet.PinFor(Https1));
        Assert.Single(wallet.NodePins);

        wallet.SetPin(Https1, null);
        Assert.Empty(wallet.NodePins);

        Assert.Throws<ArgumentException>(() => wallet.SetPin(Http3, PinA));
        Assert.Throws<ArgumentException>(() => wallet.SetPin(Https1, PinA.ToUpperInvariant()));
    }

    /// <summary>Returns the field names of every wallet object, in order, so two payloads can be compared by shape.</summary>
    private static string FieldNames(string json)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        return string.Join(',', doc.RootElement.GetProperty("wallets")[0].EnumerateObject().Select(p => p.Name));
    }
}

/// <summary>Checks the node checks against a TLS node in this process: a pinned node is accepted only with its own
/// certificate, a changed certificate is reported as such and never as an unverified one, and reading a certificate
/// sends no request.</summary>
public sealed class NodePinProbeTests
{
    [Fact]
    public async Task RightPinPassesWhateverTheChain()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(node.Url, null, NodePin.Of(cert));

        Assert.Equal(4242UL, probe.Height);
        Assert.Equal(1, node.Requests);
    }

    [Fact]
    public async Task WrongPinRaisesTheChangedCertificate()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        using X509Certificate2 other = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        NodeCertificateChangedException ex = await Assert.ThrowsAsync<NodeCertificateChangedException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync(node.Url, null, NodePin.Of(other)));

        Assert.Equal(NodePin.Of(cert), ex.Fingerprint);
        Assert.False(MoneroDiagnostics.IsUnverifiedTls(ex));
        Assert.Equal(0, node.Requests);
    }

    [Fact]
    public async Task WithoutAPinASelfSignedNodeOnAnotherComputerIsStillRefused()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var proxy = new Socks4aStandIn();

        InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync($"https://node.test:{new Uri(node.Url).Port}", proxy.Address));

        Assert.IsNotType<NodeCertificateChangedException>(ex);
        Assert.True(MoneroDiagnostics.IsUnverifiedTls(ex));
        Assert.Equal(0, node.Requests);
    }

    /// <summary>Every failed handshake looks the same to the probe, so only a certificate that was read by the same route tells a node
    /// that shows its own from one that shows none.</summary>
    [Fact]
    public async Task OnlyANodeThatShowsACertificateCountsAsOneWithItsOwn()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var proxy = new Socks4aStandIn();
        string address = $"https://node.test:{new Uri(node.Url).Port}";
        InvalidOperationException refused = await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address));
        Assert.True(await MoneroDiagnostics.ShowsItsOwnCertificateAsync(refused, address, proxy.Address));
        Assert.Equal(["node.test", "node.test"], proxy.Hosts); // the certificate came by the route of the probe
        Assert.Equal(0, node.Requests);

        // An https:// address whose port speaks plain HTTP.
        using var plain = new TcpListener(IPAddress.Loopback, 0);
        plain.Start();
        Task serving = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient client = await plain.AcceptTcpClientAsync();
                _ = await client.GetStream().ReadAsync(new byte[4096]);
                await client.GetStream().WriteAsync("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
            }
        });
        address = $"https://node.test:{((IPEndPoint)plain.LocalEndpoint).Port}";
        InvalidOperationException garbled = await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address));
        Assert.True(MoneroDiagnostics.IsUnverifiedTls(garbled));
        Assert.False(await MoneroDiagnostics.ShowsItsOwnCertificateAsync(garbled, address, proxy.Address));
        await serving;

        // A failure that is none of TLS asks nothing more.
        int asked = proxy.Hosts.Count;
        Assert.False(await MoneroDiagnostics.ShowsItsOwnCertificateAsync(new IOException("no answer"), address, proxy.Address));
        Assert.Equal(asked, proxy.Hosts.Count);
    }

    [Fact]
    public async Task APinForANodeThatCannotBePinnedThrows()
    {
        await Assert.ThrowsAsync<ArgumentException>(() =>
            MoneroDiagnostics.ProbeDaemonInfoAsync("http://127.0.0.1:1", null, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    }

    [Fact]
    public async Task ReadingACertificateSendsNoRequest()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        NodeCertificate shown = await MoneroDiagnostics.ReadCertificateAsync(node.Url, null);

        Assert.Equal(NodePin.Of(cert), shown.Fingerprint);
        Assert.Equal("node.test", shown.IssuedTo);
        Assert.Equal("node.test", shown.IssuedBy);
        Assert.False(shown.Vouched);
        Assert.True(shown.ValidUntil > DateTime.UtcNow);
        await Task.Delay(200); // a request, had one been sent, would have arrived by now
        Assert.Equal(0, node.Requests);
    }

    [Fact]
    public async Task OnlyAnHttpsNodeCertificateCanBeRead()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => MoneroDiagnostics.ReadCertificateAsync("http://127.0.0.1:1", null));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            MoneroDiagnostics.ReadCertificateAsync("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", null));
    }

    [Fact]
    public async Task TheTestChainCheckOfAPinnedLocalNodeUsesThePin()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert, "{\"height\":11,\"nettype\":\"fakechain\"}");

        Assert.Equal(LocalTestChain.Unknown, await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, null));
        Assert.Equal(PortOwnerCheck.IsSupported ? LocalTestChain.Yes : LocalTestChain.No,
            await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, null, NodePin.Of(cert)));
    }
}

/// <summary>Makes self-signed certificates for the TLS test nodes.</summary>
internal static class TestCertificates
{
    /// <summary>Returns a new self-signed certificate for <paramref name="name"/> and 127.0.0.1 with its private key,
    /// loaded from PKCS#12 so a TLS server can use it on every platform.</summary>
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

/// <summary>Serves one get_info answer per TLS connection on a loopback port, and counts the requests that arrive
/// after a completed handshake.</summary>
internal sealed class TlsTestNode : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly X509Certificate2 _certificate;
    private readonly byte[] _body;
    private readonly Task _accepting;
    private int _requests;

    public TlsTestNode(X509Certificate2 certificate, string body = "{\"height\":4242,\"target_height\":4242,\"synchronized\":true}")
    {
        _certificate = certificate;
        _body = Encoding.UTF8.GetBytes(body);
        _listener.Start();
        _accepting = AcceptAsync();
    }

    public string Url => $"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    /// <summary>Gets the number of connections that sent any bytes after the handshake.</summary>
    public int Requests => Volatile.Read(ref _requests);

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
                byte[] buffer = new byte[8192];
                int read = await tls.ReadAsync(buffer, _stop.Token);
                if (read <= 0)
                {
                    return;
                }

                Interlocked.Increment(ref _requests);
                await tls.WriteAsync(Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {_body.Length}\r\nConnection: close\r\n\r\n"), _stop.Token);
                await tls.WriteAsync(_body, _stop.Token);
                await tls.FlushAsync(_stop.Token);
            }
            catch (Exception)
            {
                // a refused handshake ends here, as it should; the error type differs between platforms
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
