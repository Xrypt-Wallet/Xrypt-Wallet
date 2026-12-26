using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a bracketed node address reads the same to monero-wallet-rpc as to the program (epee tries an IPv6
/// pattern first, with a lazy scheme and a greedy host), and that node probes follow no redirect, read at most 64 KiB
/// and clean the node's text before it is shown. Also covers the route a node test takes for unsaved settings.
/// </summary>
public class NodeAddressAndProbeTests
{
    [Theory]
    [InlineData("http://evil.example/x://[::1]:18081")] // epee reads scheme "http://evil.example/x" and host ::1
    [InlineData("http://[::1]:18081/[x]")]
    [InlineData("http://[::1]/x]y")] // the epee host extends to the last ']'
    [InlineData("http://[::1]]:18081")]
    public void BracketsAllowedOnlyAroundIPv6Host(string address)
    {
        Assert.False(DaemonAddress.IsValid(address));
        Assert.False(DaemonAddress.IsLoopback(address));
    }

    [Theory]
    [InlineData("http://[::1]:18081")]
    [InlineData("https://[2001:db8::7]:18089/")] // no path, and a port, since S1-01
    public void BracketedIPv6HostParses(string address) => Assert.True(DaemonAddress.IsValid(address));

    /// <summary>Runs a loopback HTTP server that answers every request with <paramref name="response"/>.</summary>
    private static async Task<T> WithNodeAsync<T>(string response, Func<string, Task<T>> probe)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var stop = new CancellationTokenSource();
        Task serve = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(stop.Token);
                NetworkStream stream = client.GetStream();
                var reader = new StreamReader(stream, Encoding.ASCII);
                while (!string.IsNullOrEmpty(await reader.ReadLineAsync(stop.Token)))
                {
                    // skip the request line and headers
                }

                await stream.WriteAsync(Encoding.UTF8.GetBytes(response), stop.Token);
            }
        });
        try
        {
            return await probe($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
        }
        finally
        {
            await stop.CancelAsync();
            listener.Stop();
            try { await serve; } catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException or IOException) { }
        }
    }

    [Fact]
    public async Task ProbeDoesNotFollowRedirect()
    {
        // The redirect target is a node that would answer, so following it would return a height.
        string answer = "{\"height\":4242,\"status\":\"OK\"}";
        int heights = await WithNodeAsync(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n{answer}",
            async real =>
            {
                string redirect = $"HTTP/1.1 302 Found\r\nLocation: {real}/get_height\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                return await WithNodeAsync(redirect, async node =>
                {
                    Assert.Equal(4242UL, await MoneroDiagnostics.ProbeDaemonAsync(real, null));
                    InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonAsync(node, null));
                    Assert.Contains("HTTP 302", ex.Message, StringComparison.Ordinal);
                    return 1;
                });
            });
        Assert.Equal(1, heights);
    }

    [Fact]
    public async Task ProbeCapsBodyAndCleansNodeText()
    {
        string big = "{\"height\":1,\"pad\":\"" + new string('x', MoneroDiagnostics.MaxProbeResponseBytes) + "\"}";
        await WithNodeAsync(
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {big.Length}\r\nConnection: close\r\n\r\n{big}",
            async node =>
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonAsync(node, null));
                return 0;
            });

        string lure = "Bad\u202Egateway\u0007 call +1 555 0100";
        await WithNodeAsync(
            $"HTTP/1.1 500 Server Error\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {Encoding.UTF8.GetByteCount(lure)}\r\nConnection: close\r\n\r\n{lure}",
            async node =>
            {
                InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonAsync(node, null));
                Assert.DoesNotContain('\u202E', ex.Message);
                Assert.DoesNotContain('\u0007', ex.Message);
                return 0;
            });
    }

    /// <summary>.NET quotes a status line or header it cannot read in its message, so a node could put a text of its own, as
    /// long as it likes, on the screen.</summary>
    [Theory]
    [InlineData("Your wallet is locked.\u001b[31m\u0007 ")]
    [InlineData("HTTP/1.1 200 OK\r\nyour wallet is locked\u001b\u0007 call us ")]
    public async Task WhatANodeAnswersInPlaceOfHttpIsCleanedAndCut(string answer)
    {
        await WithNodeAsync(answer + new string('A', 30_000) + "\r\n\r\n", async node =>
        {
            InvalidOperationException probe = await Assert.ThrowsAsync<InvalidOperationException>(() => MoneroDiagnostics.ProbeDaemonAsync(node, null));
            Assert.InRange(probe.Message.Length, 1, 400);
            Assert.DoesNotContain('\u001b', probe.Message);
            Assert.DoesNotContain('\u0007', probe.Message);
            return 0;
        });
    }

    /// <summary>A request canceled while a name is looked up, because another route or none was chosen, reaches nothing.</summary>
    [Fact]
    public async Task ARequestCanceledDuringTheLookupConnectsToNothing()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var node = new DnsEndPoint("node.example", ((IPEndPoint)listener.LocalEndpoint).Port);
            using var canceled = new CancellationTokenSource();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => MoneroDiagnostics.ConnectAsync(node, (_, _) =>
            {
                canceled.Cancel(); // the answer comes all the same
                return Task.FromResult(new[] { IPAddress.Loopback });
            }, canceled.Token));
            Assert.False(listener.Pending());

            using Socket connected = await MoneroDiagnostics.ConnectAsync(node, (_, _) => Task.FromResult(new[] { IPAddress.Loopback }), CancellationToken.None);
            Assert.True(connected.Connected);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void AnInstallerCleansTheReasonOfAServer()
    {
        using var answer = new HttpResponseMessage(HttpStatusCode.NotFound) { ReasonPhrase = "Gone\u001b[31m " + new string('A', 5_000) };
        string said = Assert.Throws<Xrypt.Engine.Provisioning.WalletRpcInstallException>(
            () => Xrypt.Engine.Provisioning.WalletRpcInstaller.EnsureOk(answer, new Uri("https://downloads.example/"))).Message;
        Assert.InRange(said.Length, 1, 200);
        Assert.DoesNotContain('\u001b', said);
    }

    // The route a node test takes for settings that are on screen but not saved.

    private const string RemoteNode = "http://node.example:18081";

    /// <summary>Checks that with the own-proxy option selected and no usable proxy typed, the test is refused instead of
    /// passing an empty field, which the HTTP client would treat as no proxy and expose the user's address.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("not-a-proxy")]
    [InlineData("http://127.0.0.1:9050")]
    [InlineData("host:0")]
    [InlineData("host:65536")]
    [InlineData("host:")]
    [InlineData(":9050")]
    public void OwnProxyModeWithoutProxyRefusesRemoteTest(string? typed)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => NodeProbe.ForUnsavedSettings(NodeProbe.ModeOwnProxy, typed, RemoteNode));
        Assert.Contains("IP address:port", ex.Message); // S1-04: only an IP address is accepted (SOCKS4a)
    }

    [Theory]
    [InlineData("127.0.0.1:9050")]
    [InlineData("  127.0.0.1:9050  ")]
    public void OwnProxyModeRoutesRemoteTestThroughProxy(string typed)
    {
        NodeProbe route = NodeProbe.ForUnsavedSettings(NodeProbe.ModeOwnProxy, typed, RemoteNode);
        Assert.Equal("127.0.0.1:9050", route.Proxy);
        Assert.False(route.StartBuiltInTor);
    }

    /// <summary>Checks that a local node is reached directly whatever route is selected, as the wallet reaches it.</summary>
    [Theory]
    [InlineData(NodeProbe.ModeOwnProxy, "", "http://127.0.0.1:18081")]
    [InlineData(NodeProbe.ModeOwnProxy, "127.0.0.1:9050", "http://127.0.0.1:18081")]
    [InlineData(NodeProbe.ModeOwnProxy, "127.0.0.1:9050", "http://localhost:18081")]
    [InlineData(NodeProbe.ModeOwnProxy, "not-a-proxy", "http://[::1]:18081")]
    [InlineData(NodeProbe.ModeBuiltInTor, "", "http://127.0.0.1:18081")]
    [InlineData(NodeProbe.ModeDirect, "", "http://localhost:18081")]
    public void LocalNodeIsTestedDirectly(int mode, string typed, string node) =>
        Assert.Equal(new NodeProbe(false, null), NodeProbe.ForUnsavedSettings(mode, typed, node));

    /// <summary>An .onion or .i2p name on a route that does not carry it goes to a DNS server or a Tor exit, which could
    /// answer with a node of its own, and the program trusts such a node by its name.</summary>
    [Theory]
    [InlineData("http://abcdefghijklmnop.onion:18081", false, false, "needs Tor")]
    [InlineData("http://ABCDEFGHIJKLMNOP.ONION:18081", false, false, "needs Tor")]
    [InlineData("http://abcdefghijklmnop.onion:18081", true, false, null)]
    [InlineData("http://abcdefghijklmnop.onion:18081", false, true, null)]
    [InlineData("https://node.i2p:18081", false, false, "needs an I2P proxy")]
    [InlineData("https://node.i2p:18081", true, false, "needs an I2P proxy")]
    [InlineData("https://node.i2p:18081", false, true, null)]
    [InlineData("http://node.example:18081", false, false, null)]
    [InlineData("http://onion.example:18081", false, false, null)]
    [InlineData("not an address", false, false, null)]
    [InlineData(null, false, false, null)]
    public void ANameTheRouteCannotCarryIsRefused(string? node, bool builtInTor, bool ownProxy, string? says)
    {
        string? problem = NodeProbe.RouteProblem(node, builtInTor, ownProxy);
        Assert.Equal(says is null, problem is null);
        Assert.Contains(says ?? string.Empty, problem ?? string.Empty, StringComparison.Ordinal);

        int mode = builtInTor ? NodeProbe.ModeBuiltInTor : ownProxy ? NodeProbe.ModeOwnProxy : NodeProbe.ModeDirect;
        Exception? test = Record.Exception(() => NodeProbe.ForUnsavedSettings(mode, "127.0.0.1:9050", node));
        Assert.Equal(problem, test?.Message); // the test in Settings follows the same rule
    }

    [Fact]
    public void TorAndDirectModesKeepTheirRoutes()
    {
        Assert.Equal(new NodeProbe(true, null), NodeProbe.ForUnsavedSettings(NodeProbe.ModeBuiltInTor, "127.0.0.1:9050", RemoteNode));
        Assert.Equal(new NodeProbe(false, null), NodeProbe.ForUnsavedSettings(NodeProbe.ModeDirect, "127.0.0.1:9050", RemoteNode));
        Assert.Equal(new NodeProbe(false, null), NodeProbe.ForUnsavedSettings(NodeProbe.ModeDirect, "", "not an address"));
    }

    [Theory]
    [InlineData("127.0.0.1:9050", true)]
    [InlineData("tor.example:1", false)] // wallet-rpc takes no host name (S1-04)
    [InlineData("[::1]:9050", true)]
    [InlineData("10.0.0.1:65535", true)]
    [InlineData("socks5://127.0.0.1:9050", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("host:port", false)]
    [InlineData("host:-1", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsSocksHostPortAcceptsHostAndPort(string? proxy, bool valid) => Assert.Equal(valid, NodeProbe.IsSocksHostPort(proxy));

    /// <summary>Checks that the port is plain digits and the host a name or an address. A sign, a space, user info
    /// before an @, a path or an unbracketed IPv6 address would be read one way by wallet-rpc and another way by the
    /// program's own SOCKS connections, which parse the same text as a URI.</summary>
    [Theory]
    [InlineData("127.0.0.1:+9050")]
    [InlineData("127.0.0.1: 9050")]
    [InlineData("127.0.0.1:9050 ")]
    [InlineData("user@127.0.0.1:9050")]
    [InlineData("user:pass@127.0.0.1:9050")]
    [InlineData("tor example:9050")]
    [InlineData("127.0.0.1/x:9050")]
    [InlineData("::1:9050")]
    [InlineData("[tor.example]:9050")]
    public void IsSocksHostPortRejectsOddPortOrHost(string proxy) => Assert.False(NodeProbe.IsSocksHostPort(proxy));

    [Theory]
    [InlineData("[fe80::1]:1080")]
    [InlineData("10.0.0.2:09050")]
    public void IsSocksHostPortAcceptsNameOrAddress(string proxy) => Assert.True(NodeProbe.IsSocksHostPort(proxy));
}
