using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Xrypt.Engine.Rpc;
using Xunit;
using Xunit.Abstractions;

namespace Xrypt.Chain.Tests;

/// <summary>
/// Checks what the real monero-wallet-rpc is told about its node at startup. By default it trusts any loopback node,
/// whoever runs it, so the program writes <c>untrusted-daemon=1</c> into the session's config file for every node that
/// is not the user's own. The node address and the trust flag stay off the command line, which any local account can
/// read (OH2-05), and the file is shredded once the backend is up, so the test reads the choice from
/// <see cref="MoneroProcessManager.PassedUntrustedDaemon"/> and checks /proc/&lt;pid&gt;/cmdline only for what is absent.
/// This is the only test that starts the real program with that flag, since a local regtest node is the user's own.
/// </summary>
public sealed class NodeTrustAtLaunchTests(ITestOutputHelper output)
{
    [Fact]
    public async Task ForeignNodeStartsUntrustedAndWorks()
    {
        if (!IntegrationEnv.Configured)
        {
            output.WriteLine(IntegrationEnv.SkipReason);
            return;
        }

        IPAddress? lan = OwnNonLoopbackAddress();
        if (!OperatingSystem.IsLinux() || !DaemonAddress.IsLoopback(IntegrationEnv.Daemon) || lan is null
            || !DaemonAddress.TryParse(IntegrationEnv.Daemon, out Uri local))
        {
            output.WriteLine("SKIPPED: needs Linux (/proc), a node on this computer and a network address other than loopback.");
            return;
        }

        // The same node behind an address that is not loopback looks like any remote node to the program.
        await using var relay = new Relay(lan, local.Port);
        string elsewhere = $"http://{lan}:{relay.Port}";
        Assert.False(MoneroDiagnostics.IsOwnLocalNode(elsewhere));

        var options = new WalletRpcOptions { AllowMismatchedDaemonVersion = IntegrationEnv.IsRegtest };
        var pm = new MoneroProcessManager(IntegrationEnv.WalletRpc!, options);
        try
        {
            using MoneroRpcClient client = await pm.StartServerAsync(IntegrationEnv.Network, elsewhere);
            Assert.True(pm.PassedUntrustedDaemon, "the node behind another address was declared untrusted");
            NoTrustFlagOrNodeOnCommandLine(Arguments(pm), elsewhere);

            // wallet-rpc accepted the flag: it started, created a wallet and reached the node.
            await client.CreateWalletAsync("trustprobe", "pw");
            await client.RefreshAsync();
            Assert.True((await client.GetHeightAsync()).Height > 0);
            Assert.True(relay.Connections > 0, "monero-wallet-rpc reached the node through the other address");
        }
        finally
        {
            await pm.DisposeAsync();
        }

        // Under its loopback address the node is the user's own when this account runs it, so neither flag is passed
        // and the wallet-rpc default (trusting a local node) applies.
        bool ownNode = MoneroDiagnostics.IsOwnLocalNode(IntegrationEnv.Daemon);
        var own = new MoneroProcessManager(IntegrationEnv.WalletRpc!, IntegrationEnv.Options);
        try
        {
            using MoneroRpcClient client = await own.StartServerAsync(IntegrationEnv.Network, IntegrationEnv.Daemon!);
            Assert.Equal(!ownNode, own.PassedUntrustedDaemon);
            NoTrustFlagOrNodeOnCommandLine(Arguments(own), IntegrationEnv.Daemon!);
            output.WriteLine($"the node on this computer is {(ownNode ? "this account's: no trust switch" : "not this account's: untrusted-daemon=1 in the config file")}");
        }
        finally
        {
            await own.DisposeAsync();
        }
    }

    private static string[] Arguments(MoneroProcessManager pm) =>
        File.ReadAllText($"/proc/{pm.ProcessId}/cmdline").Split('\0', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>OH2-05: the trust flags and the node address go into the config file, never onto the command line.
    /// <c>--trusted-daemon</c> is passed nowhere (wallet-rpc refuses it with <c>--untrusted-daemon</c>).</summary>
    private static void NoTrustFlagOrNodeOnCommandLine(string[] arguments, string daemon)
    {
        Assert.DoesNotContain("--untrusted-daemon", arguments);
        Assert.DoesNotContain("--trusted-daemon", arguments);
        Assert.DoesNotContain("--daemon-address", arguments);
        Assert.DoesNotContain(arguments, a => a.Contains(new Uri(daemon).Authority, StringComparison.OrdinalIgnoreCase));
    }

    private static IPAddress? OwnNonLoopbackAddress() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));

    /// <summary>Listens on one of this computer's network addresses and relays every connection, in both directions,
    /// to a port on the loopback address.</summary>
    private sealed class Relay : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _accepting;
        private readonly int _target;
        private int _connections;

        public Relay(IPAddress listenOn, int targetPort)
        {
            _target = targetPort;
            _listener = new TcpListener(listenOn, 0);
            _listener.Start();
            _accepting = AcceptAsync();
        }

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public int Connections => Volatile.Read(ref _connections);

        private async Task AcceptAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient inbound = await _listener.AcceptTcpClientAsync(_stop.Token);
                    Interlocked.Increment(ref _connections);
                    _ = CarryAsync(inbound);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // the relay was stopped
            }
        }

        private async Task CarryAsync(TcpClient inbound)
        {
            try
            {
                using (inbound)
                using (var outbound = new TcpClient())
                {
                    await outbound.ConnectAsync(IPAddress.Loopback, _target, _stop.Token);
                    NetworkStream a = inbound.GetStream();
                    NetworkStream b = outbound.GetStream();
                    await Task.WhenAny(a.CopyToAsync(b, _stop.Token), b.CopyToAsync(a, _stop.Token));
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
                // the connection closed
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            await _accepting;
            _stop.Dispose();
        }
    }
}
