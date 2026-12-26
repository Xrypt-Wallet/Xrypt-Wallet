using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks which trust a node gets (<see cref="NodeTrust"/>): a pin wins, then the user's skip, then read first for
/// an https:// node on another computer; everything else is not checked.</summary>
public sealed class NodeTofuTrustTests
{
    private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string Clearnet = "https://node.example.org:18089";

    [Fact]
    public void APinWinsOverASkip()
    {
        NodeTrust trust = NodeTrust.For(Clearnet, Pin, skipped: true);
        Assert.Equal(NodeTrustKind.Pinned, trust.Kind);
        Assert.Equal(Pin, trust.Pin);
        Assert.Equal(NodeTrust.Pinned(Pin), trust);
    }

    [Fact]
    public void ASkippedNodeIsNotChecked() => Assert.Equal(NodeTrust.NotChecked, NodeTrust.For(Clearnet, null, skipped: true));

    [Fact]
    public void AnHttpsNodeOnAnotherComputerIsReadFirst()
    {
        Assert.Equal(NodeTrust.ReadFirst, NodeTrust.For(Clearnet, null, skipped: false));
        Assert.Equal(NodeTrust.ReadFirst, NodeTrust.For("https://203.0.113.7:18089", null, skipped: false));
        Assert.Null(NodeTrust.ReadFirst.Pin);
    }

    [Theory]
    [InlineData("https://127.0.0.1:18089")]
    [InlineData("https://127.8.9.10:18089")]
    [InlineData("https://localhost:18089")]
    [InlineData("https://[::1]:18089")]
    [InlineData("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089")]
    [InlineData("https://node.example.i2p:18089")]
    [InlineData("http://node.example.org:18081")]
    [InlineData("not a node")]
    public void EverythingElseIsNotChecked(string address)
    {
        Assert.False(NodeTrust.ReadsFirst(address));
        Assert.Equal(NodeTrust.NotChecked, NodeTrust.For(address, null, skipped: false));
    }

    [Theory]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("01:23")]
    [InlineData("")]
    public void APinOfAnyOtherFormIsRefused(string pin)
    {
        Assert.Throws<ArgumentException>(() => NodeTrust.Pinned(pin));
        Assert.Throws<ArgumentException>(() => NodeTrust.For(Clearnet, pin, skipped: false));
    }

    /// <summary>The default value reads as pinned without a pin, which the checks refuse instead of checking nothing.</summary>
    [Fact]
    public async Task AnUnsetTrustNeverChecksNothing()
    {
        NodeTrust unset = default;
        Assert.Equal(NodeTrustKind.Pinned, unset.Kind);
        Assert.Null(unset.Pin);
        await Assert.ThrowsAsync<ArgumentException>(() => MoneroDiagnostics.ProbeDaemonInfoAsync(Clearnet, null, unset));
    }
}

/// <summary>Checks the unchecked marks a wallet keeps (<see cref="WalletCredentials.UncheckedNodes"/>): set and cleared
/// against pins, carried with their nodes, dropped with them, and counted only for the wallet's own nodes.</summary>
public sealed class NodeTofuCredentialsTests
{
    private const string Pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Https1 = "https://one.example.org:18089";
    private const string Https2 = "https://two.example.org:18089";
    private const string Http3 = "http://three.example.org:18081";
    private const string Https4 = "https://four.example.org:18089";

    [Fact]
    public void ASkipAndAPinExcludeEachOther()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1 };
        wallet.SetPin(Https1, Pin);
        wallet.MarkUnchecked(Https1, skip: true);
        Assert.Null(wallet.PinFor(Https1));
        Assert.True(wallet.IsUnchecked(Https1));
        Assert.Equal(NodeTrust.NotChecked, wallet.TrustFor(Https1));

        wallet.SetPin(Https1 + "/", Pin); // another form of the same node
        Assert.Equal(Pin, wallet.PinFor(Https1));
        Assert.False(wallet.IsUnchecked(Https1));
        Assert.Empty(wallet.UncheckedNodes);
        Assert.Equal(NodeTrust.Pinned(Pin), wallet.TrustFor(Https1));
    }

    /// <summary>Remove the pin and taking back a skip both leave a node not pinned yet, which the next start reads.</summary>
    [Fact]
    public void RemovingAPinOrASkipLeavesTheNodeNotPinnedYet()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1, BackupNodes = { Https2 } };
        wallet.SetPin(Https1, Pin);
        wallet.SetPin(Https1, null);
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(Https1));

        wallet.MarkUnchecked(Https2, skip: true);
        wallet.MarkUnchecked(Https2.ToUpperInvariant(), skip: false);
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(Https2));
        Assert.Empty(wallet.UncheckedNodes);

        wallet.MarkUnchecked(Https2, skip: true);
        wallet.SetPin(Https2, null);
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(Https2));
    }

    [Fact]
    public void OnlyAnHttpsNodeCanBeSkipped()
    {
        var wallet = new WalletCredentials { DaemonAddress = Http3 };
        Assert.Throws<ArgumentException>(() => wallet.MarkUnchecked(Http3, skip: true));
        Assert.Throws<ArgumentException>(() =>
            wallet.MarkUnchecked("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089", skip: true));
        Assert.Empty(wallet.UncheckedNodes);
    }

    [Fact]
    public void MarksFollowTheirNodesAndLeaveWithThem()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1, BackupNodes = { Https2, Http3 } };
        wallet.MarkUnchecked(Https1, skip: true);
        wallet.SetPin(Https2, Pin);

        wallet.UseBackupNode(0); // the rotation keeps every node, and so every mark and pin
        Assert.Equal(Https2, wallet.DaemonAddress);
        Assert.Equal(Pin, wallet.PinFor(wallet.DaemonAddress));
        Assert.True(wallet.IsUnchecked(Https1));

        wallet.UseNode(Https1.ToUpperInvariant() + "/"); // a backup chosen by hand trades places, marks included
        Assert.True(wallet.IsUnchecked(wallet.DaemonAddress));
        Assert.Equal(Pin, wallet.PinFor(Https2));

        wallet.UseNode(Https4); // an address outside the list replaces the node, whose mark goes with it
        Assert.False(wallet.IsUnchecked(Https1));
        Assert.Empty(wallet.UncheckedNodes);
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(Https4));

        wallet.MarkUnchecked(Https2, skip: true);
        wallet.BackupNodes = WalletCredentials.CleanBackupNodes([Https2 + "/", Https2, Http3, "junk"], wallet.DaemonAddress);
        Assert.True(wallet.IsUnchecked(Https2)); // a cleaned list keeps the node, so it keeps its mark

        wallet.BackupNodes.Remove(wallet.BackupNodes.First(n => WalletCredentials.SameNode(n, Https2)));
        wallet.DropOrphanPins(); // a removed backup takes its mark with it
        Assert.Empty(wallet.UncheckedNodes);
        Assert.Empty(wallet.NodePins);
    }

    [Fact]
    public void AMarkCountsOnlyForTheWalletsOwnNodes()
    {
        var wallet = new WalletCredentials { DaemonAddress = Https1 };
        wallet.UncheckedNodes.Add(Https4); // left over in memory, outside the wallet's nodes
        Assert.False(wallet.IsUnchecked(Https4));
        Assert.Equal(NodeTrust.ReadFirst, wallet.TrustFor(Https4));
        Assert.Empty(SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0].UncheckedNodes);
    }
}

/// <summary>Checks that the unchecked marks are kept in a field every slot writes, so the vault shows nothing about which
/// profile pinned or skipped what, and that a slot read with junk in it never reads a node as not checked.</summary>
public sealed class NodeTofuPayloadTests
{
    private const string Pin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private const string Https1 = "https://one.example.org:18089";
    private const string Https2 = "https://two.example.org:18089";
    private const string Http3 = "http://three.example.org:18081";
    private const string Https4 = "https://four.example.org:18089";

    [Fact]
    public void MarksSurviveRoundTrip()
    {
        var wallet = new WalletCredentials { Mnemonic = "words", DaemonAddress = Https1, BackupNodes = { Https2, Http3 } };
        wallet.MarkUnchecked(Https1, skip: true);
        wallet.SetPin(Https2, Pin);

        WalletCredentials back = SlotContent.Deserialize(SlotContent.Serialize(WalletProfile.OfOne(wallet)), out _).Wallets[0];

        Assert.True(back.IsUnchecked(Https1));
        Assert.Equal(NodeTrust.NotChecked, back.TrustFor(Https1));
        Assert.Equal(NodeTrust.Pinned(Pin), back.TrustFor(Https2));
        Assert.Equal(new[] { Https1 }, back.UncheckedNodes);
    }

    [Fact]
    public void TheFieldIsWrittenInEverySlotWithTheSameShape()
    {
        string plain = Json(new WalletCredentials { Mnemonic = "w" });
        var pinned = new WalletCredentials { Mnemonic = "w", DaemonAddress = Https1 };
        pinned.SetPin(Https1, Pin);
        var skipped = new WalletCredentials { Mnemonic = "w", DaemonAddress = Https1 };
        skipped.MarkUnchecked(Https1, skip: true);

        Assert.Contains("\"pins\":{},\"unchecked\":[]", plain, StringComparison.Ordinal);
        Assert.Contains("\"unchecked\":[]", Json(pinned), StringComparison.Ordinal);
        Assert.Contains($"\"pins\":{{}},\"unchecked\":[\"{Https1}\"]", Json(skipped), StringComparison.Ordinal);
        Assert.Equal(FieldNames(plain), FieldNames(Json(pinned)));
        Assert.Equal(FieldNames(plain), FieldNames(Json(skipped)));
    }

    [Fact]
    public void APayloadWithoutTheFieldReadsAsNoSkip()
    {
        byte[] old = Encoding.UTF8.GetBytes(
            "{\"v\":1,\"wipeOther\":false,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"name\":\"W\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + Https1 +
            "\",\"nodes\":[],\"pins\":{},\"frozen\":[],\"payments\":{}}],\"contacts\":[]}");

        WalletCredentials w = SlotContent.Deserialize(old, out _).Wallets[0];

        Assert.Empty(w.UncheckedNodes);
        Assert.Equal(NodeTrust.ReadFirst, w.TrustFor(Https1)); // a 1.0.6 vault meets its unpinned node as not pinned yet
    }

    [Fact]
    public void JunkIsDroppedAndNeverReadsAsNotChecked()
    {
        string tooLong = "https://" + new string('a', 250) + ".example.org:18089";
        string junk = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + Https1 +
                      "\",\"nodes\":[\"" + Https2 + "\",\"" + Http3 + "\"],\"pins\":{},\"unchecked\":[" +
                      $"\"{Https4}\"," + // not a node of this wallet
                      $"\"{Http3}\"," + // an http:// node has nothing to check
                      $"\"{tooLong}\"," +
                      "\"https://one.example.org:18089@127.0.0.1:1\"," + // not a clean address
                      "null,\"\"," +
                      $"\"{Https2}/\",\"{Https2.ToUpperInvariant()}\"]}}],\"contacts\":[]}}";

        WalletCredentials w = SlotContent.Deserialize(Encoding.UTF8.GetBytes(junk), out _).Wallets[0];

        Assert.Equal(new[] { Https2 }, w.UncheckedNodes); // once, keyed as the wallet holds the node
        Assert.Equal(NodeTrust.ReadFirst, w.TrustFor(Https1));
        Assert.Equal(NodeTrust.NotChecked, w.TrustFor(Https2));
    }

    [Fact]
    public void ThePinWinsOnRead()
    {
        string both = "{\"v\":1,\"active\":\"x\",\"wallets\":[{\"id\":\"x\",\"type\":0,\"network\":1,\"mnemonic\":\"m\",\"daemonAddress\":\"" + Https1 +
                      $"\",\"nodes\":[],\"pins\":{{\"{Https1}\":\"{Pin}\"}},\"unchecked\":[\"{Https1}\"]}}],\"contacts\":[]}}";

        WalletCredentials w = SlotContent.Deserialize(Encoding.UTF8.GetBytes(both), out _).Wallets[0];

        Assert.Equal(NodeTrust.Pinned(Pin), w.TrustFor(Https1));
        Assert.Empty(w.UncheckedNodes);
    }

    private static string Json(WalletCredentials wallet) => Encoding.UTF8.GetString(SlotContent.Serialize(WalletProfile.OfOne(wallet)));

    private static string FieldNames(string json)
    {
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        return string.Join(',', doc.RootElement.GetProperty("wallets")[0].EnumerateObject().Select(p => p.Name));
    }
}

/// <summary>Checks that the launch options do not depend on where a pin came from: a pin read at launch goes in as a stored
/// one does, and a pin never comes with the flag that switches the check off.</summary>
public sealed class NodeTofuArgumentsTests
{
    private const string Pin = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    [Theory]
    [InlineData(null)]
    [InlineData("127.0.0.1:9050")]
    public void AnyTrustGivesOneOfTheTwoFormsAndNeverBoth(string? proxy)
    {
        IReadOnlyList<string> pinned = MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", proxy, untrustedDaemon: true, Pin);
        IReadOnlyList<string> notChecked = MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", proxy, untrustedDaemon: true);

        Assert.Contains(Pin, pinned);
        Assert.DoesNotContain("--daemon-ssl-allow-any-cert", pinned);
        Assert.Contains("--daemon-ssl-allow-any-cert", notChecked);
        Assert.DoesNotContain("--daemon-ssl-allowed-fingerprints", notChecked);
        Assert.Equal("enabled", pinned[pinned.ToList().IndexOf("--daemon-ssl") + 1]);
        Assert.Equal("enabled", notChecked[notChecked.ToList().IndexOf("--daemon-ssl") + 1]);
    }
}

/// <summary>Checks the node checks under each trust against a self-signed TLS node in this process.</summary>
public sealed class NodeTofuProbeTests
{
    /// <summary>The read at a launch takes the timeout it is given, so a slow route (Tor, a proxy) gets more time there
    /// than the interactive check's 10 s.</summary>
    [Fact]
    public async Task TheCertificateReadTakesTheTimeoutItIsGiven()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var slow = new FlakyFront(new Uri(node.Url).Port, drop: 0, delay: TimeSpan.FromSeconds(1.5));
        string address = $"https://127.0.0.1:{slow.Port}";

        await Assert.ThrowsAnyAsync<Exception>(
            () => MoneroDiagnostics.ReadCertificateAsync(address, null, TimeSpan.FromSeconds(0.5), CancellationToken.None));
        NodeCertificate shown = await MoneroDiagnostics.ReadCertificateAsync(address, null, TimeSpan.FromSeconds(10), CancellationToken.None);

        Assert.Equal(NodePin.Of(cert), shown.Fingerprint);
        Assert.True(MoneroProcessManager.LaunchCertificateTimeout > TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task NotCheckedAcceptsASelfSignedNodeAsTheBackendDoes()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(node.Url, null, NodeTrust.NotChecked);

        Assert.Equal(4242UL, probe.Height);
        Assert.Equal(1, node.Requests);
    }

    /// <summary>An .onion or .i2p node is never offered a pin and the backend does not check its certificate, so neither
    /// does the program's own check: it must learn the height of such a node.</summary>
    [Theory]
    [InlineData("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")]
    [InlineData("node.b32.i2p")]
    public async Task AnOnionOrI2pNodeWithItsOwnCertificateIsReadAsTheBackendReadsIt(string host)
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var proxy = new Socks4aStandIn();
        string address = $"https://{host}:{new Uri(node.Url).Port}";

        DaemonProbe probe = await MoneroDiagnostics.ProbeDaemonInfoAsync(address, proxy.Address, NodeTrust.For(address, storedPin: null, skipped: false));

        Assert.Equal(4242UL, probe.Height);
        Assert.Equal(host, Assert.Single(proxy.Hosts));
    }

    /// <summary>A check that names no trust takes the address into account like the backend, so no caller calls such a node
    /// unverified or silent.</summary>
    [Theory]
    [InlineData("abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")]
    [InlineData("node.b32.i2p")]
    [InlineData("127.0.0.1")]
    public async Task ACheckWithoutATrustReadsSuchANodeToo(string host)
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var proxy = new Socks4aStandIn();
        string address = $"https://{host}:{new Uri(node.Url).Port}";
        string? route = host == "127.0.0.1" ? null : proxy.Address;

        Assert.Equal(4242UL, await MoneroDiagnostics.ProbeDaemonAsync(address, route));
        Assert.Equal(4242UL, (await MoneroDiagnostics.ProbeDaemonInfoAsync(address, route)).Height);
    }

    /// <summary>The height a new seed starts from is asked before its backend starts, and a node that is not pinned yet may show
    /// any certificate for it. A refusal would leave the new wallet to scan the whole chain.</summary>
    [Fact]
    public async Task TheHeightOfANewSeedIsReadFromANodeNotPinnedYet()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var proxy = new Socks4aStandIn();
        await using var service = new MoneroWalletService(Path.Combine(Path.GetTempPath(), "no-such-folder", "monero-wallet-rpc"), proxy.Address);

        await Assert.ThrowsAnyAsync<Exception>( // there is no backend here, and the node was asked before that is noticed
            () => service.GenerateNewWalletAsync(MoneroNetwork.Mainnet, $"https://node.test:{new Uri(node.Url).Port}"));

        Assert.Equal(1, node.Requests);
    }

    [Fact]
    public async Task PinnedAcceptsOnlyItsCertificate()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        using X509Certificate2 other = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        Assert.Equal(4242UL, await MoneroDiagnostics.ProbeDaemonAsync(node.Url, null, NodeTrust.Pinned(NodePin.Of(cert))));
        NodeCertificateChangedException changed = await Assert.ThrowsAsync<NodeCertificateChangedException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync(node.Url, null, NodeTrust.Pinned(NodePin.Of(other))));
        Assert.Equal(NodePin.Of(cert), changed.Fingerprint);
    }

    /// <summary>A node not pinned yet is checked by the system's authorities, as Test does for a typed node; a self-signed
    /// one is refused before any request, and the message names both choices.</summary>
    [Fact]
    public async Task ANodeNotPinnedYetStillRefusesASelfSignedCertificate()
    {
        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);

        InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => MoneroDiagnostics.ProbeDaemonInfoAsync(node.Url, null, NodeTrust.ReadFirst));

        Assert.True(MoneroDiagnostics.IsUnverifiedTls(ex));
        Assert.Contains("Pin its certificate in Manage wallet, Name & node, or choose Use without checking.", ex.Message, StringComparison.Ordinal);
        Assert.Equal(0, node.Requests);
    }
}

/// <summary>
/// Checks the read-first launch of <see cref="MoneroProcessManager"/>. A self-signed TLS node in this process stands in for
/// an https:// node on another computer, reached by name through a SOCKS4a stand-in (a node on this computer is never
/// read), and a small Python server stands in for wallet-rpc (Linux only, as in the other stand-in tests). It copies the
/// node lines of its config file, without the login, for the test to read. The tests that start it return at once on
/// Windows and macOS, since xunit 2 has no skip at run time; the chain tests run the same launch with the real
/// wallet-rpc on the Linux and macOS CI jobs.
/// </summary>
[Collection(LiveBackendsCollection.Name)]
public sealed class NodeTofuLaunchTests : IDisposable
{
    private const string Python = "/usr/bin/python3";
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtofu_").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static bool CanRun => OperatingSystem.IsLinux() && File.Exists(Python) && File.Exists("/proc/net/tcp");

    private string NodeLinesFile => Path.Combine(_dir, "node.conf");

    // Writes the node lines of --config-file (never the login) next to the test, then binds --rpc-bind-port and answers
    // every JSON-RPC request with a plain result, over TLS with the session key and certificate, as wallet-rpc does.
    private const string ChildScript = """
        import socket, ssl, sys, threading
        args = sys.argv
        port = int(args[args.index('--rpc-bind-port') + 1])
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(args[args.index('--rpc-ssl-certificate') + 1], args[args.index('--rpc-ssl-private-key') + 1])
        with open(args[args.index('--config-file') + 1]) as f:
            lines = [l for l in f.read().splitlines() if not l.startswith('rpc-login=')]
        with open('@OUT@', 'w') as f:
            f.write('\n'.join(lines) + '\n')
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', port)); s.listen(8)
        def serve(c):
            try:
                c = tls.wrap_socket(c, server_side=True)
            except (OSError, ssl.SSLError):
                return
            f = c.makefile('rb')
            while True:
                if not f.readline(): return
                n = 0
                while True:
                    l = f.readline()
                    if l in (b'\r\n', b''): break
                    if l.lower().startswith(b'content-length:'): n = int(l.split(b':')[1])
                f.read(n)
                body = b'{"jsonrpc":"2.0","id":"0","result":{"version":65562}}'
                c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
        while True:
            c, _ = s.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
        """;

    private string StandIn()
    {
        string py = Path.Combine(_dir, "child.py");
        File.WriteAllText(py, ChildScript.Replace("@OUT@", NodeLinesFile, StringComparison.Ordinal));
        string bin = Path.Combine(_dir, "monero-wallet-rpc");
        File.WriteAllText(bin, $"#!/bin/sh\nexec {Python} {py} \"$@\"\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(bin, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return bin;
    }

    private static WalletCredentials Secrets(string node) => new()
    {
        Kind = WalletKind.Seed,
        Network = MoneroNetwork.Mainnet,
        Mnemonic = "tofu stand in seed words",
        DaemonAddress = node,
        EphemeralWalletPassword = "FILEPASSWORD0123",
    };

    private string NodeLines() => File.ReadAllText(NodeLinesFile);

    [Fact]
    public async Task ANodeNotPinnedYetIsReadFirstAndTheBackendRunsPinnedToIt()
    {
        if (!CanRun)
        {
            return;
        }

        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var socks = new Socks4aStandIn();
        string address = $"https://node.test:{new Uri(node.Url).Port}";

        await using var backend = new MoneroProcessManager(StandIn(), new WalletRpcOptions { ProxyAddress = socks.Address });
        using MoneroRpcClient client = await backend.StartFromSeedAsync(Secrets(address));

        Assert.Equal(NodePin.Of(cert), backend.SessionCertificate?.Fingerprint);
        Assert.Equal("node.test", backend.SessionCertificate?.IssuedTo);
        Assert.False(backend.PassedAllowAnyCert);
        string lines = NodeLines();
        Assert.Contains($"\ndaemon-ssl-allowed-fingerprints={NodePin.Of(cert)}\n", lines, StringComparison.Ordinal);
        Assert.Contains("\ndaemon-ssl=enabled\n", lines, StringComparison.Ordinal);
        Assert.DoesNotContain("allow-any-cert", lines, StringComparison.Ordinal);
        Assert.Contains("node.test", socks.Hosts); // read by the backend's own route
        Assert.Equal(0, node.Requests); // the read is a handshake, never a request
    }

    [Fact]
    public async Task APinnedNodeIsNotReadAgainAndASkippedOneStartsUnchecked()
    {
        if (!CanRun)
        {
            return;
        }

        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var socks = new Socks4aStandIn();
        string address = $"https://node.test:{new Uri(node.Url).Port}";
        string bin = StandIn();

        WalletCredentials pinned = Secrets(address);
        pinned.SetPin(address, NodePin.Of(cert));
        await using (var backend = new MoneroProcessManager(bin, new WalletRpcOptions { ProxyAddress = socks.Address }))
        {
            using MoneroRpcClient client = await backend.StartFromSeedAsync(pinned);
            Assert.Null(backend.SessionCertificate);
            Assert.False(backend.PassedAllowAnyCert);
            Assert.Contains($"\ndaemon-ssl-allowed-fingerprints={NodePin.Of(cert)}\n", NodeLines(), StringComparison.Ordinal);
        }

        WalletCredentials skipped = Secrets(address);
        skipped.MarkUnchecked(address, skip: true);
        await using (var backend = new MoneroProcessManager(bin, new WalletRpcOptions { ProxyAddress = socks.Address }))
        {
            using MoneroRpcClient client = await backend.StartFromSeedAsync(skipped);
            Assert.Null(backend.SessionCertificate);
            Assert.True(backend.PassedAllowAnyCert);
            Assert.DoesNotContain("allowed-fingerprints", NodeLines(), StringComparison.Ordinal);
        }

        Assert.Empty(socks.Hosts); // neither start read anything
    }

    [Fact]
    public async Task ALoopbackNodeAndAHelperAreNeverRead()
    {
        if (!CanRun)
        {
            return;
        }

        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var socks = new Socks4aStandIn();
        string bin = StandIn();

        await using (var backend = new MoneroProcessManager(bin))
        {
            using MoneroRpcClient client = await backend.StartFromSeedAsync(Secrets(node.Url)); // https://127.0.0.1:port
            Assert.Null(backend.SessionCertificate);
            Assert.True(backend.PassedAllowAnyCert);
        }

        await using (var helper = new MoneroProcessManager(bin, new WalletRpcOptions { ProxyAddress = socks.Address, IsHelper = true }))
        {
            using MoneroRpcClient client = await helper.StartFromSeedAsync(Secrets($"https://node.test:{new Uri(node.Url).Port}"));
            Assert.Null(helper.SessionCertificate);
            Assert.True(helper.PassedAllowAnyCert);
        }

        Assert.Empty(socks.Hosts);
    }

    /// <summary>A route that drops the first handshake (a Tor circuit that failed) is read once more before the launch
    /// gives up.</summary>
    [Fact]
    public async Task ACertificateReadThatFailsOnceIsTriedAgain()
    {
        if (!CanRun)
        {
            return;
        }

        using X509Certificate2 cert = TestCertificates.Make("node.test");
        await using var node = new TlsTestNode(cert);
        await using var front = new FlakyFront(new Uri(node.Url).Port, drop: 1, delay: TimeSpan.Zero);
        await using var socks = new Socks4aStandIn();
        string address = $"https://node.test:{front.Port}";

        await using var backend = new MoneroProcessManager(StandIn(), new WalletRpcOptions { ProxyAddress = socks.Address });
        using MoneroRpcClient client = await backend.StartFromSeedAsync(Secrets(address));

        Assert.Equal(NodePin.Of(cert), backend.SessionCertificate?.Fingerprint);
        Assert.True(front.Connections >= 2, $"connections: {front.Connections}");
        Assert.Contains($"\ndaemon-ssl-allowed-fingerprints={NodePin.Of(cert)}\n", NodeLines(), StringComparison.Ordinal);
    }

    /// <summary>A node that refuses the handshake, or does not answer at all, stops the launch before any process starts
    /// and before anything connects to the node. Runs on every platform: the stand-in is never started.</summary>
    [Fact]
    public async Task AnUnreadableCertificateStopsTheLaunchBeforeAnyProcess()
    {
        using var refusing = new TcpListener(IPAddress.Loopback, 0);
        refusing.Start();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using TcpClient c = await refusing.AcceptTcpClientAsync(stop.Token);
                    c.Client.Send("HTTP/1.1 400 Bad Request\r\n\r\n"u8); // plain text where a handshake was expected
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        });

        int closedPort;
        using (var closed = new TcpListener(IPAddress.Loopback, 0))
        {
            closed.Start();
            closedPort = ((IPEndPoint)closed.LocalEndpoint).Port;
        }

        await using var socks = new Socks4aStandIn();
        string bin = StandIn();
        try
        {
            foreach (int port in new[] { ((IPEndPoint)refusing.LocalEndpoint).Port, closedPort })
            {
                await using var backend = new MoneroProcessManager(bin, new WalletRpcOptions { ProxyAddress = socks.Address });
                NodeCertificateUnreadableException ex = await Assert.ThrowsAsync<NodeCertificateUnreadableException>(
                    () => backend.StartFromSeedAsync(Secrets($"https://node.test:{port}")));

                Assert.Equal(
                    "The certificate of the node could not be read, so the wallet did not connect to it. Check the node and press Retry, or pick another node in Manage wallet.",
                    ex.Message);
                Assert.NotNull(ex.InnerException);
                Assert.Null(backend.ProcessId);
                Assert.Null(backend.SessionCertificate);
                Assert.Null(backend.SessionDirectory);
                Assert.False(File.Exists(NodeLinesFile));
            }
        }
        finally
        {
            await stop.CancelAsync();
            refusing.Stop();
        }
    }
}

/// <summary>Forwards connections on a loopback port to a target port on 127.0.0.1: it resets the first
/// <c>drop</c> connections at once and holds each later one for <c>delay</c> before it forwards it, so a test can play a
/// route that loses a handshake or a slow one.</summary>
internal sealed class FlakyFront : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly int _targetPort;
    private readonly TimeSpan _delay;
    private readonly Task _accepting;
    private int _drop;
    private int _connections;

    public FlakyFront(int targetPort, int drop, TimeSpan delay)
    {
        _targetPort = targetPort;
        _drop = drop;
        _delay = delay;
        _listener.Start();
        _accepting = AcceptAsync();
    }

    /// <summary>Gets the port to connect to.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>Gets the number of connections accepted, dropped ones included.</summary>
    public int Connections => Volatile.Read(ref _connections);

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                Interlocked.Increment(ref _connections);
                if (Interlocked.Decrement(ref _drop) >= 0)
                {
                    client.Client.LingerState = new LingerOption(true, 0); // a reset, as a failed circuit gives
                    client.Dispose();
                    continue;
                }

                _ = Task.Run(() => ForwardAsync(client));
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // stopped
        }
    }

    private async Task ForwardAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                await Task.Delay(_delay, _stop.Token);
                using var upstream = new TcpClient();
                await upstream.ConnectAsync(IPAddress.Loopback, _targetPort, _stop.Token);
                NetworkStream near = client.GetStream();
                NetworkStream far = upstream.GetStream();
                await Task.WhenAny(near.CopyToAsync(far, _stop.Token), far.CopyToAsync(near, _stop.Token));
            }
            catch (Exception)
            {
                // the connection ended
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

/// <summary>Stands in for Tor as a SOCKS4a proxy on a loopback port: it connects every request to 127.0.0.1 at the requested
/// port, whatever the name, and records the names, so a node on this computer can be reached as if it were elsewhere.</summary>
internal sealed class Socks4aStandIn : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentQueue<string> _hosts = new();
    private readonly Task _accepting;

    public Socks4aStandIn()
    {
        _listener.Start();
        _accepting = AcceptAsync();
    }

    /// <summary>Gets the proxy as host:port.</summary>
    public string Address => $"127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    /// <summary>Gets the names asked for, in order.</summary>
    public IReadOnlyList<string> Hosts => [.. _hosts];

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
                NetworkStream stream = client.GetStream();
                byte[] head = new byte[8];
                await stream.ReadExactlyAsync(head, _stop.Token);
                int port = (head[2] << 8) | head[3];
                await ReadZeroEndedAsync(stream); // the user id
                bool named = head[4] == 0 && head[5] == 0 && head[6] == 0 && head[7] != 0;
                _hosts.Enqueue(named ? await ReadZeroEndedAsync(stream) : new IPAddress(head.AsSpan(4, 4)).ToString());

                using var upstream = new TcpClient();
                try
                {
                    await upstream.ConnectAsync(IPAddress.Loopback, port, _stop.Token);
                }
                catch (SocketException)
                {
                    await stream.WriteAsync(new byte[] { 0, 0x5B, 0, 0, 0, 0, 0, 0 }, _stop.Token); // refused
                    return;
                }

                await stream.WriteAsync(new byte[] { 0, 0x5A, 0, 0, 0, 0, 0, 0 }, _stop.Token);
                NetworkStream node = upstream.GetStream();
                await Task.WhenAny(stream.CopyToAsync(node, _stop.Token), node.CopyToAsync(stream, _stop.Token));
            }
            catch (Exception)
            {
                // the connection ended
            }
        }
    }

    private async Task<string> ReadZeroEndedAsync(NetworkStream stream)
    {
        var text = new StringBuilder();
        byte[] one = new byte[1];
        while (true)
        {
            await stream.ReadExactlyAsync(one, _stop.Token);
            if (one[0] == 0)
            {
                return text.ToString();
            }

            text.Append((char)one[0]);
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
