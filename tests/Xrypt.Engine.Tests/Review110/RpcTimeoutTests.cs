using System.Net;
using System.Net.Sockets;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review110;

/// <summary>A backend that does not answer in time is a <see cref="TimeoutException"/>, while the caller's own cancellation
/// (a lock) stays an <see cref="OperationCanceledException"/>. The screens say nothing about the second one.</summary>
public sealed class RpcTimeoutTests
{
    [Fact]
    public async Task TheLimitIsATimeoutAndALockIsNot()
    {
        using var silent = new TcpListener(IPAddress.Loopback, 0); // accepts and never answers
        silent.Start();
        var endpoint = new Uri($"http://127.0.0.1:{((IPEndPoint)silent.LocalEndpoint).Port}");

        using (var client = new MoneroRpcClient(endpoint) { TimeoutForTesting = TimeSpan.FromMilliseconds(200) })
        {
            TimeoutException late = await Assert.ThrowsAsync<TimeoutException>(() => client.GetBalanceAsync(0));
            Assert.Contains("took too long", late.Message, StringComparison.Ordinal);
        }

        using (var client = new MoneroRpcClient(endpoint))
        using (var locked = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetBalanceAsync(0, locked.Token));
        }
    }
}
