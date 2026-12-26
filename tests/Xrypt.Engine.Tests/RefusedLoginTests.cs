using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks what the client does with an answer of 401. wallet-rpc refuses a right login now and then when two calls run beside
/// each other, and it checks the login before it runs a call, so the call is sent again. The first question to a backend that
/// has just started is not: there a 401 means that another program holds the port.
/// </summary>
public sealed class RefusedLoginTests
{
    /// <summary>Answers the first requests with 401, or an answer of its own, and counts them.</summary>
    private sealed class Server : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private int _requests;

        public Server(int refusals, string answer = "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"tx_hash\":\"ab\",\"version\":7}}")
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        using TcpClient client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        using NetworkStream stream = client.GetStream();
                        await ReadRequestAsync(stream).ConfigureAwait(false);
                        string reply = Interlocked.Increment(ref _requests) <= refusals
                            ? "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            : $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n{answer}";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(reply)).ConfigureAwait(false);
                    }
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException)
                {
                    // the test is over
                }
            });
        }

        public int Requests => Volatile.Read(ref _requests);

        public Uri Endpoint => new($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");

        public void Dispose() => _listener.Dispose();

        /// <summary>Reads until the body is whole; every request here ends with the brace that closes it.</summary>
        private static async Task ReadRequestAsync(NetworkStream stream)
        {
            var text = new StringBuilder();
            byte[] chunk = new byte[4096];
            int length = -1, start = 0;
            while (length < 0 || text.Length < start + length)
            {
                int read = await stream.ReadAsync(chunk).ConfigureAwait(false);
                if (read == 0)
                {
                    return;
                }

                text.Append(Encoding.ASCII.GetString(chunk, 0, read));
                string so = text.ToString();
                start = so.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4;
                if (length < 0 && start > 3)
                {
                    string line = so.Split("\r\n").First(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                    length = int.Parse(line["Content-Length:".Length..], System.Globalization.CultureInfo.InvariantCulture);
                }
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(MoneroRpcClient.MaxResends)]
    public async Task ARefusedCallIsSentAgain(int refusals)
    {
        using var server = new Server(refusals);
        using var client = new MoneroRpcClient(server.Endpoint);

        Assert.Equal("ab", (await client.RelayTxAsync("00")).TxHash);
        Assert.Equal(refusals + 1, server.Requests);
    }

    [Fact]
    public async Task ALoginThatStaysRefusedIsReported()
    {
        using var server = new Server(refusals: int.MaxValue);
        using var client = new MoneroRpcClient(server.Endpoint);

        var refused = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => client.RelayTxAsync("00"));

        Assert.Equal(401, refused.Code);
        Assert.Equal(MoneroRpcClient.MaxResends + 1, server.Requests);
    }

    [Fact]
    public async Task TheFirstQuestionToABackendIsAskedOnce()
    {
        using var server = new Server(refusals: 1);
        using var client = new MoneroRpcClient(server.Endpoint);

        var refused = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => client.GetVersionAsync());

        Assert.Equal(401, refused.Code);
        Assert.Equal(1, server.Requests);
    }

    /// <summary>An error the backend gives after it ran the call is never taken for a refused login, whatever its code.</summary>
    [Fact]
    public async Task AnErrorOfACallThatRanIsNotSentAgain()
    {
        using var server = new Server(refusals: 0, "{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"error\":{\"code\":401,\"message\":\"Failed to commit tx.\"}}");
        using var client = new MoneroRpcClient(server.Endpoint);

        await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => client.RelayTxAsync("00"));

        Assert.Equal(1, server.Requests);
    }
}
