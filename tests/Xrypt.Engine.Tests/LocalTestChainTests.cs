using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that --allow-mismatched-daemon-version is passed only for the user's own private test chain, meaning a
/// local node that reports itself as a regtest ("fakechain") chain.
/// </summary>
public class LocalTestChainTests
{
    [Theory]
    [InlineData("http://127.0.0.1:18081", true)]
    [InlineData("http://127.4.5.6:18081", true)]
    [InlineData("http://localhost:18081", true)]
    [InlineData("http://LOCALHOST:18081", true)]
    [InlineData("http://[::1]:18081", true)]
    [InlineData("https://127.0.0.1:443/", true)]
    [InlineData("https://127.0.0.1/monero", false)] // no port, and a path, since S1-01
    [InlineData("http://192.168.1.10:18081", false)]
    [InlineData("http://10.0.0.2:18081", false)]
    [InlineData("http://0.0.0.0:18081", false)]
    [InlineData("http://node.example.com:18081", false)]
    [InlineData("http://localhost.example.com:18081", false)]
    [InlineData("http://127.0.0.1.nip.io:18081", false)]
    [InlineData("not a url", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsLoopbackOnlyForThisComputer(string? address, bool expected) =>
        Assert.Equal(expected, DaemonAddress.IsLoopback(address));

    [Theory]
    [InlineData("fakechain", true)]
    [InlineData("mainnet", false)]
    [InlineData("stagenet", false)]
    [InlineData("testnet", false)]
    [InlineData("FAKECHAIN", false)] // only the exact value monerod writes
    public async Task LocalNodeIsTestChainOnlyForFakechain(string nettype, bool expected)
    {
        // The node runs in this process under the user's own account; where listener owners cannot be read,
        // no local node counts as the user's own test chain.
        using var node = new CannedHttpServer("{\"status\":\"OK\",\"height\":75,\"nettype\":\"" + nettype + "\"}");
        Assert.Equal(expected && PortOwnerCheck.IsSupported, await MoneroDiagnostics.IsLocalTestChainAsync(node.Url, proxyAddress: null));
        Assert.Contains("/get_info", node.RequestLine, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("{\"status\":\"OK\",\"height\":75}")]           // no nettype field
    [InlineData("{\"nettype\":42}")]                           // wrong type
    [InlineData("[\"fakechain\"]")]                            // not an object
    [InlineData("<html>fakechain</html>")]                     // not JSON
    public async Task UnexpectedAnswerIsNotTestChain(string body)
    {
        using var node = new CannedHttpServer(body);
        Assert.False(await MoneroDiagnostics.IsLocalTestChainAsync(node.Url, proxyAddress: null));
    }

    [Fact]
    public async Task UnreachableLocalNodeIsNotTestChain()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop(); // the port is now free

        Assert.True(await FreedPorts.HoldsForAFreedPortAsync(port,
            async p => !await MoneroDiagnostics.IsLocalTestChainAsync($"http://127.0.0.1:{p}", proxyAddress: null)));
    }

    [Fact]
    public async Task RemoteNodeIsNotQueried()
    {
        // 192.0.2.0/24 is TEST-NET-1 (RFC 5737), where nothing answers, so a probe would wait for its timeout. An
        // immediate return shows that no request was made for a non-loopback node.
        var sw = Stopwatch.StartNew();
        Assert.False(await MoneroDiagnostics.IsLocalTestChainAsync("http://192.0.2.1:18081", proxyAddress: null));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"took {sw.Elapsed}");
    }

    // A wallet moved to another node restarts when the node turns out to be of the other kind (test chain or not),
    // and never because of a probe that could not decide, which is the unknown answer.

    [Fact]
    public async Task SilentNodeIsUnknown()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        Assert.True(await FreedPorts.HoldsForAFreedPortAsync(port, async p =>
            await MoneroDiagnostics.ProbeLocalTestChainAsync($"http://127.0.0.1:{p}", proxyAddress: null) == LocalTestChain.Unknown
            && !await MoneroDiagnostics.IsLocalTestChainAsync($"http://127.0.0.1:{p}", proxyAddress: null)));
    }

    [Fact]
    public async Task LocalMainnetNodeIsNo()
    {
        using var node = new CannedHttpServer("{\"status\":\"OK\",\"height\":75,\"nettype\":\"mainnet\"}");
        Assert.Equal(LocalTestChain.No, await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, proxyAddress: null));
    }

    [Fact]
    public async Task OwnFakechainIsYes()
    {
        // The node runs in this process under the user's own account; where listener owners cannot be read,
        // ownership cannot be shown and the answer is no.
        using var node = new CannedHttpServer("{\"status\":\"OK\",\"height\":75,\"nettype\":\"fakechain\"}");
        Assert.Equal(PortOwnerCheck.IsSupported ? LocalTestChain.Yes : LocalTestChain.No,
            await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, proxyAddress: null));
    }

    [Fact]
    public async Task LocalNodeIsQueriedWithoutProxy()
    {
        // Tor refuses loopback addresses, so a proxied probe could only return unknown. The proxy here is a port with no
        // listener, so only a direct request can reach the node.
        var dead = new TcpListener(IPAddress.Loopback, 0);
        dead.Start();
        int deadPort = ((IPEndPoint)dead.LocalEndpoint).Port;
        dead.Stop();
        using var node = new CannedHttpServer("{\"status\":\"OK\",\"height\":75,\"nettype\":\"mainnet\"}");
        Assert.True(await FreedPorts.HoldsForAFreedPortAsync(deadPort, async p =>
            await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, proxyAddress: $"127.0.0.1:{p}") == LocalTestChain.No));
        Assert.StartsWith("GET /get_info", node.RequestLine, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NonJsonIsUnknownAndRemoteIsNo()
    {
        using var node = new CannedHttpServer("<html>fakechain</html>");
        Assert.Equal(LocalTestChain.Unknown, await MoneroDiagnostics.ProbeLocalTestChainAsync(node.Url, proxyAddress: null));
        Assert.Equal(LocalTestChain.No, await MoneroDiagnostics.ProbeLocalTestChainAsync("http://192.0.2.1:18081", proxyAddress: null));
    }

    /// <summary>Answers one HTTP request with a fixed 200 JSON body and records the request line.</summary>
    private sealed class CannedHttpServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _serve;

        public CannedHttpServer(string body)
        {
            _listener.Start();
            _serve = Task.Run(async () =>
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync();
                NetworkStream stream = client.GetStream();
                var reader = new StreamReader(stream, Encoding.ASCII);
                RequestLine = await reader.ReadLineAsync() ?? string.Empty;
                while (!string.IsNullOrEmpty(await reader.ReadLineAsync()))
                {
                    // skip the headers
                }

                byte[] content = Encoding.UTF8.GetBytes(body);
                byte[] head = Encoding.ASCII.GetBytes(
                    $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(head);
                await stream.WriteAsync(content);
            });
        }

        public string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

        public string RequestLine { get; private set; } = string.Empty;

        public void Dispose()
        {
            try { _serve.Wait(TimeSpan.FromSeconds(5)); } catch { /* the test already has its answer */ }
            _listener.Stop();
        }
    }
}
