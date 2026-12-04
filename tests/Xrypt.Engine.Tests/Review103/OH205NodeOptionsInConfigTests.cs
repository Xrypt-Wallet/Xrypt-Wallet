using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// OH2-05: the node address, the proxy and the node flags went onto wallet-rpc's command line, which every local
/// account can read. They now go into the private config file with the session login.
/// </summary>
public sealed class OH205NodeOptionsInConfigTests
{
    [Fact]
    public void NodeOptionsBecomeConfigFileLines()
    {
        IReadOnlyList<string> arguments = MoneroProcessManager.DaemonConnectionArguments("https://node.example.org:18089", "127.0.0.1:9050", untrustedDaemon: true);
        Assert.Equal(
            "daemon-address=https://node.example.org:18089\ndaemon-ssl=enabled\ndaemon-ssl-allow-any-cert=1\nproxy=127.0.0.1:9050\nuntrusted-daemon=1\n",
            Encoding.ASCII.GetString(MoneroProcessManager.ConfigFileLines(arguments)));
        Assert.Equal("daemon-address=http://127.0.0.1:18081\n",
            Encoding.ASCII.GetString(MoneroProcessManager.ConfigFileLines(MoneroProcessManager.DaemonConnectionArguments("http://127.0.0.1:18081", null, untrustedDaemon: false))));
    }

    /// <summary>The launch reports the trust flag from the config bytes it writes, matching a whole line only.</summary>
    [Fact]
    public void TheTrustLineIsFoundOnlyAsAWholeLine()
    {
        byte[] Bytes(string text) => Encoding.ASCII.GetBytes(text);
        Assert.True(MoneroProcessManager.HasConfigLine(Bytes("rpc-login=a:b\nuntrusted-daemon=1\n"), "untrusted-daemon=1"u8));
        Assert.True(MoneroProcessManager.HasConfigLine(Bytes("untrusted-daemon=1"), "untrusted-daemon=1"u8));
        Assert.False(MoneroProcessManager.HasConfigLine(Bytes("rpc-login=a:untrusted-daemon=1\n"), "untrusted-daemon=1"u8));
        Assert.False(MoneroProcessManager.HasConfigLine(Bytes("untrusted-daemon=10\n"), "untrusted-daemon=1"u8));
        Assert.False(MoneroProcessManager.HasConfigLine(Bytes("daemon-address=http://127.0.0.1:18081\n"), "untrusted-daemon=1"u8));
        Assert.False(MoneroProcessManager.HasConfigLine(ReadOnlySpan<byte>.Empty, "untrusted-daemon=1"u8));
    }

    [Fact]
    public void AValueThatWouldBreakTheFileIsRefused()
    {
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--proxy", "127.0.0.1:9050\nrpc-login=x:y"]));
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["--proxy", "127.0.0.1:9050#"]));
        Assert.Throws<ArgumentException>(() => MoneroProcessManager.ConfigFileLines(["proxy"]));
    }

    /// <summary>Against a real monero-wallet-rpc (XRYPT_WALLET_RPC): the command line names neither the node nor the
    /// proxy, and wallet-rpc still reaches the node through the proxy from the config file.</summary>
    [Fact]
    public async Task RealWalletRpcReadsTheNodeFromTheConfigFile()
    {
        string? binary = Environment.GetEnvironmentVariable("XRYPT_WALLET_RPC");
        if (string.IsNullOrEmpty(binary) || !File.Exists(binary) || !OperatingSystem.IsLinux())
        {
            return;
        }

        using var proxy = new TcpListener(IPAddress.Loopback, 0);
        proxy.Start();
        var greetings = new ConcurrentQueue<byte[]>();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    using TcpClient c = await proxy.AcceptTcpClientAsync(stop.Token);
                    var buffer = new byte[512];
                    using var read = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    read.CancelAfter(2000);
                    try
                    {
                        int n = await c.GetStream().ReadAsync(buffer, read.Token);
                        greetings.Enqueue(buffer[..n]);
                    }
                    catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                    {
                        // a client that sent nothing
                    }
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        });

        string proxyAddress = $"127.0.0.1:{((IPEndPoint)proxy.LocalEndpoint).Port}";
        await using var backend = new MoneroProcessManager(binary, new WalletRpcOptions { ProxyAddress = proxyAddress });
        using MoneroRpcClient rpc = await backend.StartServerAsync(MoneroNetwork.Stagenet, "http://node.invalid:38081");

        string commandLine = Encoding.UTF8.GetString(File.ReadAllBytes($"/proc/{backend.ProcessId}/cmdline")).Replace('\0', ' ');
        Assert.DoesNotContain("node.invalid", commandLine, StringComparison.Ordinal);
        Assert.DoesNotContain(proxyAddress, commandLine, StringComparison.Ordinal);
        Assert.DoesNotContain("--daemon-address", commandLine, StringComparison.Ordinal);
        Assert.DoesNotContain("--proxy", commandLine, StringComparison.Ordinal);

        backend.EnsureBackendIsOurs();
        await rpc.CreateWalletAsync("w", "x");
        try
        {
            await rpc.RefreshAsync(stop.Token);
        }
        catch (MoneroRpcClient.MoneroRpcException)
        {
            // the stand-in proxy connects nowhere, so the refresh fails after asking it
        }

        // SOCKS4a (version 4) with the node's name, as wallet-rpc sends it.
        Assert.Contains(greetings, g => g.Length > 8 && g[0] == 4 && Encoding.ASCII.GetString(g).Contains("node.invalid", StringComparison.Ordinal));
    }
}
