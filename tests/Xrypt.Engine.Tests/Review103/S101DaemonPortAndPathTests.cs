using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S1-01: monero-wallet-rpc reads a node address without a port as port 0 and ignores a path, while System.Uri, which
/// the program's own node checks use, reads port 80 or 443 and keeps the path. Such addresses are refused, so the
/// program never checks a node the wallet cannot reach.
/// </summary>
public sealed class S101DaemonPortAndPathTests
{
    [Theory]
    [InlineData("http://node.example")]
    [InlineData("http://node.example:")]
    [InlineData("http://node.example:0")]
    [InlineData("https://node.example")]
    [InlineData("http://node.example:18081/x")]
    [InlineData("http://node.example:18081//")]
    [InlineData("http://node.example/")]
    [InlineData("http://node.example:65536")]
    [InlineData("http://node.example:99999999999")]
    [InlineData("http://[::1]")]
    [InlineData("http://[::1]/")]
    [InlineData("http://[::1]:0")]
    [InlineData("http://[::1]:18081/monero")]
    public void AnAddressWithoutAPortOrWithAPathIsRefused(string address) => Assert.False(DaemonAddress.IsValid(address));

    [Theory]
    [InlineData("http://node.example:18081")]
    [InlineData("http://node.example:18081/")]
    [InlineData("https://node.example:443")]
    [InlineData("http://127.0.0.1:1")]
    [InlineData("http://127.0.0.1:65535")]
    [InlineData("http://[::1]:18081")]
    [InlineData("http://[::1]:18081/")]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion:18089")]
    public void AnAddressWithAnExplicitPortIsAccepted(string address) => Assert.True(DaemonAddress.IsValid(address));
}
