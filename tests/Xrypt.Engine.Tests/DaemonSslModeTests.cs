using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks that an https:// node is held to TLS without a plain-HTTP fallback while every other address keeps the wallet-rpc default.</summary>
public class DaemonSslModeTests
{
    [Theory]
    [InlineData("https://node.example.org:18089")]
    [InlineData("  https://node.example.org  ")]
    [InlineData("HTTPS://Node.Example.org:443")]
    public void HttpsNodeGetsEnabledMode(string address)
    {
        Assert.Equal("enabled", MoneroProcessManager.DaemonSslMode(address));
        // monero-wallet-rpc refuses "enabled" with system CAs alone and needs this flag (or a pin) to open a wallet.
        Assert.True(MoneroProcessManager.DaemonSslAllowAnyCert(address));
    }

    [Theory]
    [InlineData("http://node.example.org:18081")]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion:18081")]
    [InlineData("node.example.org:18081")]
    [InlineData("127.0.0.1:18081")]
    [InlineData("")]
    public void OtherNodeGetsAutodetectMode(string address)
    {
        Assert.Equal("autodetect", MoneroProcessManager.DaemonSslMode(address));
        Assert.False(MoneroProcessManager.DaemonSslAllowAnyCert(address));
    }
}

/// <summary>Covers the wallet-rpc arguments that describe how the node is reached.</summary>
public class DaemonConnectionArgumentsTests
{
    /// <summary>Joins the arguments for a node that is not the user's own, which includes every remote node.</summary>
    private static string Joined(string address, string? proxy) =>
        string.Join(' ', MoneroProcessManager.DaemonConnectionArguments(address, proxy, untrustedDaemon: true));

    [Fact]
    public void DirectHttpNodeAddsOnlyUntrustedFlag() =>
        Assert.Equal("--daemon-address http://node.example.org:18081 --untrusted-daemon", Joined("  http://node.example.org:18081 ", null));

    [Fact]
    public void HttpsNodeAddsTlsFlags() =>
        Assert.Equal("--daemon-address https://node.example.org:18089 --daemon-ssl enabled --daemon-ssl-allow-any-cert --untrusted-daemon",
            Joined("https://node.example.org:18089", null));

    [Theory]
    [InlineData("http://node.example.org:18081")]
    [InlineData("http://node.example.org")]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18089")]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion")]
    public void ProxiedNodeAddsAllowAnyCert(string address) =>
        Assert.Equal($"--daemon-address {address} --daemon-ssl-allow-any-cert --proxy 127.0.0.1:9050 --untrusted-daemon", Joined(address, "127.0.0.1:9050"));

    [Theory]
    [InlineData(null)]
    [InlineData("127.0.0.1:9050")]
    public void NoFlagIsRepeated(string? proxy)
    {
        // wallet-rpc refuses to start with a repeated flag or with both trust flags.
        var arguments = MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", proxy, untrustedDaemon: true);
        Assert.Equal(1, arguments.Count(a => a == "--daemon-ssl-allow-any-cert"));
        Assert.Equal(1, arguments.Count(a => a == "--untrusted-daemon"));
        Assert.DoesNotContain("--trusted-daemon", arguments);
        Assert.Equal(proxy is null ? 6 : 8, arguments.Count);
    }

    [Fact]
    public void ProxyFlagIsKept() =>
        Assert.Contains(" --proxy 127.0.0.1:9150", Joined("https://node.example.org", "127.0.0.1:9150"));

    /// <summary>Checks that the user's own local node keeps the wallet-rpc default, which trusts a local node, so
    /// neither trust flag is passed.</summary>
    [Fact]
    public void OwnNodeGetsNoTrustFlag()
    {
        var arguments = MoneroProcessManager.DaemonConnectionArguments("http://127.0.0.1:18081", null, untrustedDaemon: false);
        Assert.Equal(new[] { "--daemon-address", "http://127.0.0.1:18081" }, arguments);
        Assert.DoesNotContain(MoneroProcessManager.DaemonConnectionArguments("https://127.0.0.1:18081", "127.0.0.1:9050", untrustedDaemon: false),
            a => a.Contains("trusted-daemon", StringComparison.Ordinal));
    }

    /// <summary>
    /// Checks the launch decision. By default wallet-rpc trusts any loopback node whoever runs it, so it is told the
    /// node is untrusted unless a process of this account listens on the node's port, the same rule a node switch
    /// applies.
    /// </summary>
    [Fact]
    public void LoopbackNodeOfOtherAccountIsUntrusted()
    {
        static bool Untrusted(string address) =>
            MoneroProcessManager.DaemonConnectionArguments(address, null, untrustedDaemon: !MoneroDiagnostics.IsOwnLocalNode(address))
                .Contains("--untrusted-daemon");

        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        string node = $"http://127.0.0.1:{port}";
        try
        {
            // Where listener owners cannot be read (macOS), no node counts as the user's own.
            Assert.Equal(!PortOwnerCheck.IsSupported, Untrusted(node));
        }
        finally
        {
            listener.Stop();
        }

        // With no listener the node is not this account's; fresh ports are tried if another listener took this one.
        Assert.True(FreedPorts.HoldsForAFreedPort(port, p => Untrusted($"http://127.0.0.1:{p}")));
        Assert.True(Untrusted("http://127.0.0.1")); // no explicit port
        Assert.True(Untrusted("http://node.example.org:18081"));
    }
}
