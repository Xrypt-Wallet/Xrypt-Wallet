using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that the sync state comes from the node's own report. A node still downloading the chain says so in
/// get_info, and its height is then not the network tip, so a wallet caught up with it is not synced and a real
/// restore height above it is not a typo. A node that omits the field counts as caught up.
/// </summary>
public sealed class DaemonSyncTests
{
    /// <summary>Runs a loopback HTTP server that answers one request with a 200 JSON <paramref name="body"/> and
    /// returns the request line it received.</summary>
    private static async Task<(T Result, string RequestLine)> WithNodeAsync<T>(string body, Func<string, Task<T>> probe)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string requestLine = string.Empty;
        Task serve = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            NetworkStream stream = client.GetStream();
            var reader = new StreamReader(stream, Encoding.ASCII);
            requestLine = await reader.ReadLineAsync() ?? string.Empty;
            while (!string.IsNullOrEmpty(await reader.ReadLineAsync()))
            {
                // skip the headers
            }

            byte[] content = Encoding.UTF8.GetBytes(body);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {content.Length}\r\nConnection: close\r\n\r\n"));
            await stream.WriteAsync(content);
        });
        try
        {
            T result = await probe($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}");
            await serve.WaitAsync(TimeSpan.FromSeconds(5));
            return (result, requestLine);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task SyncingNodeReportsStillSyncing()
    {
        (DaemonProbe probe, string asked) = await WithNodeAsync(
            "{\"status\":\"OK\",\"height\":1900000,\"target_height\":3800000,\"synchronized\":false}",
            node => MoneroDiagnostics.ProbeDaemonInfoAsync(node, null));

        Assert.Contains("/get_info", asked, StringComparison.Ordinal);
        Assert.Equal(1_900_000UL, probe.Height);
        Assert.Equal(3_800_000UL, probe.TargetHeight);
        Assert.True(probe.SynchronizedKnown);
        Assert.False(probe.Synchronized);
        Assert.True(probe.StillSyncing);
    }

    [Fact]
    public async Task SynchronizedNodeReportsHeight()
    {
        (DaemonProbe probe, _) = await WithNodeAsync(
            "{\"status\":\"OK\",\"height\":3800000,\"target_height\":0,\"synchronized\":true}",
            node => MoneroDiagnostics.ProbeDaemonInfoAsync(node, null));
        (ulong height, _) = await WithNodeAsync(
            "{\"status\":\"OK\",\"height\":3800000,\"target_height\":0,\"synchronized\":true}",
            node => MoneroDiagnostics.ProbeDaemonAsync(node, null));

        Assert.False(probe.StillSyncing);
        Assert.True(probe.Synchronized && probe.SynchronizedKnown);
        Assert.Equal(3_800_000UL, height);
    }

    [Fact]
    public async Task NodeWithoutSyncFieldCountsAsSynced()
    {
        (DaemonProbe probe, _) = await WithNodeAsync("{\"height\":4242}", node => MoneroDiagnostics.ProbeDaemonInfoAsync(node, null));

        Assert.Equal(4242UL, probe.Height);
        Assert.False(probe.SynchronizedKnown);
        Assert.True(probe.Synchronized);
        Assert.False(probe.StillSyncing);
        Assert.Equal(0UL, probe.TargetHeight);
    }

    [Theory]
    [InlineData("{\"status\":\"OK\"}")]
    [InlineData("[{\"height\":5}]")]
    public async Task AnswerWithoutHeightIsRejected(string body)
    {
        (Exception? error, _) = await WithNodeAsync(body, async node =>
            await Record.ExceptionAsync(() => MoneroDiagnostics.ProbeDaemonInfoAsync(node, null)));

        Assert.IsType<InvalidOperationException>(error);
        Assert.Contains("no height field", error!.Message, StringComparison.Ordinal);
    }
}
