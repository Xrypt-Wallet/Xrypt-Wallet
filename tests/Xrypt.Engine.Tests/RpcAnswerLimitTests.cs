using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that the client never reads more of a response than the program needs: a few kilobytes for get_version,
/// which runs before the port owner is checked, and a large but bounded amount for every other call, so a program on
/// the port cannot stream until memory runs out.
/// </summary>
public sealed class RpcAnswerLimitTests
{
    /// <summary>Answers one request with a JSON body of <paramref name="bodyBytes"/> bytes, or an endless one, with a
    /// Content-Length header when <paramref name="declare"/> is set, and counts the bytes it managed to send.</summary>
    private sealed class Backend : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly Task _serve;
        private long _sent;

        public Backend(long? bodyBytes, bool declare)
        {
            _listener.Start();
            Endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");
            _serve = Task.Run(() => ServeAsync(bodyBytes, declare));
        }

        public Uri Endpoint { get; }

        public long Sent => Interlocked.Read(ref _sent);

        private async Task ServeAsync(long? bodyBytes, bool declare)
        {
            using TcpClient client = await _listener.AcceptTcpClientAsync();
            using NetworkStream stream = client.GetStream();
            var head = new StringBuilder();
            byte[] one = new byte[1];
            while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && await stream.ReadAsync(one) == 1)
            {
                head.Append((char)one[0]);
            }

            string text = head.ToString();
            int at = text.IndexOf("Content-Length:", StringComparison.OrdinalIgnoreCase);
            int length = at < 0 ? 0 : int.Parse(text[(at + 15)..text.IndexOf('\r', at)].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            await stream.ReadExactlyAsync(new byte[length]);

            string prefix = "{\"id\":\"1\",\"jsonrpc\":\"2.0\",\"result\":{\"version\":1,\"note\":\"";
            string suffix = "\"}}";
            string headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                             + (declare && bodyBytes is long n ? $"Content-Length: {n}\r\n" : string.Empty) + "\r\n";
            try
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(headers + prefix));
                long filler = bodyBytes is long total ? total - prefix.Length - suffix.Length : long.MaxValue;
                byte[] chunk = Encoding.ASCII.GetBytes(new string('a', 16 * 1024));
                for (long left = filler; left > 0; left -= chunk.Length)
                {
                    int count = (int)Math.Min(chunk.Length, left);
                    await stream.WriteAsync(chunk.AsMemory(0, count));
                    Interlocked.Add(ref _sent, count);
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes(suffix));
            }
            catch (IOException)
            {
                // the client stopped reading and closed the connection, as expected
            }
        }

        public async ValueTask DisposeAsync()
        {
            _listener.Stop();
            try
            {
                await _serve;
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
            }
        }
    }

    [Fact]
    public async Task EndlessVersionAnswerIsRejectedEarly()
    {
        await using var backend = new Backend(bodyBytes: null, declare: false);
        using var client = new MoneroRpcClient(backend.Endpoint);

        var refused = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => client.GetVersionAsync());
        Assert.Contains("too large", refused.Message, StringComparison.Ordinal);
        Assert.True(backend.Sent < 64L * 1024 * 1024, $"read {backend.Sent} bytes of an answer without end");
    }

    [Fact]
    public async Task OversizeDeclaredLengthIsRejectedUnread()
    {
        await using var backend = new Backend(bodyBytes: MoneroRpcClient.MaxVersionResponseBytes + 1, declare: true);
        using var client = new MoneroRpcClient(backend.Endpoint);

        var refused = await Assert.ThrowsAsync<MoneroRpcClient.MoneroRpcException>(() => client.GetVersionAsync());
        Assert.Contains("too large", refused.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LargeAnswerWithinLimitIsRead(bool declare)
    {
        // Far larger than any get_version, like a long get_transfers, and read in full by every call except get_version.
        const int Size = 8 * 1024 * 1024;
        await using (var backend = new Backend(bodyBytes: Size, declare))
        using (var client = new MoneroRpcClient(backend.Endpoint))
        {
            GetVersionResult result = await client.CallAsync<GetVersionResult>("get_transfers");
            Assert.Equal(1u, result.Version);
        }

        // A version response exactly at its limit is still read.
        await using (var backend = new Backend(bodyBytes: MoneroRpcClient.MaxVersionResponseBytes, declare))
        using (var client = new MoneroRpcClient(backend.Endpoint))
        {
            Assert.Equal(1u, (await client.GetVersionAsync()).Version);
        }
    }
}
