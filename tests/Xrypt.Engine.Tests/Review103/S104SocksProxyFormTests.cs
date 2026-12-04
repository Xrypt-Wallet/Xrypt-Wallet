using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S1-04: monero-wallet-rpc takes only an IP address in --proxy and speaks only SOCKS4a, so Settings accepted proxies
/// (a host name, a SOCKS5-only proxy) with which no wallet could open. Only IP addresses pass now, and the program's
/// own node checks use SOCKS4a too.
/// </summary>
public sealed class S104SocksProxyFormTests
{
    [Theory]
    [InlineData("localhost:9050")]
    [InlineData("tor.example:9050")]
    [InlineData("127.1:9050")]
    [InlineData("2130706433:9050")]
    public void AHostNameOrAnOddIpv4FormIsRefused(string proxy) => Assert.False(NodeProbe.IsSocksHostPort(proxy));

    [Theory]
    [InlineData("127.0.0.1:9050")]
    [InlineData("192.168.1.20:1080")]
    [InlineData("[::1]:9050")]
    public void AnIpAddressAndPortPass(string proxy) => Assert.True(NodeProbe.IsSocksHostPort(proxy));

    [Fact]
    public async Task TheNodeCheckSpeaksSocks4aWithTheNodeName()
    {
        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        proxy.Start();
        Task<byte[]> greeting = Task.Run(async () =>
        {
            using TcpClient c = await proxy.AcceptTcpClientAsync();
            var buffer = new byte[256];
            int n = await c.GetStream().ReadAsync(buffer);
            return buffer[..n];
        });

        await Assert.ThrowsAnyAsync<Exception>(() =>
            MoneroDiagnostics.ProbeDaemonInfoAsync("http://node.invalid:18081", $"127.0.0.1:{((IPEndPoint)proxy.LocalEndpoint).Port}"));
        byte[] first = await greeting.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(4, first[0]); // SOCKS version 4, with the name after the user id (4a)
        Assert.Contains("node.invalid", Encoding.ASCII.GetString(first), StringComparison.Ordinal);
    }
}
