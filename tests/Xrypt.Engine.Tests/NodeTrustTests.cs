using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that a local node counts as the user's own only when the user's own account runs it, since another account
/// on the node's port could relabel a mainnet wallet as a test chain, disable the fork check and receive every key
/// image. Also checks that another process's wildcard listener next to the wallet backend fails the owner check on every
/// system (SPEC-1.0.9 C6), whatever bind precedence would do.
/// </summary>
public class NodeTrustTests
{
    private const string Header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    private static string Row(string local, string state, uint uid) =>
        $"   0: {local} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid.ToString(CultureInfo.InvariantCulture)}        0 12345 1 0000000000000000 100 0 0 10 0";

    private static PortOwnerCheck.Listener Linux(int port, uint me, IEnumerable<string>? tcp = null, IEnumerable<string>? tcp6 = null) =>
        PortOwnerCheck.LinuxListenerOwner(new[] { Header }.Concat(tcp ?? []), new[] { Header }.Concat(tcp6 ?? []), port, me);

    [Fact]
    public void LinuxSeesOtherAccountListener()
    {
        const int Port = 18081; // 46A1
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, Linux(Port, 1000, [Row("0100007F:46A1", "0A", 1000)]));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, Linux(Port, 0, [Row("0200007F:46A1", "0A", 0)], [Row("00000000000000000000000001000000:46A1", "0A", 0)]));

        // Another account on the loopback address itself, on all addresses, or over IPv6.
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, Linux(Port, 1000, [Row("0100007F:46A1", "0A", 1001)]));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, Linux(Port, 1000, [Row("0100007F:46A1", "0A", 1000), Row("00000000:46A1", "0A", 1001)]));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, Linux(Port, 1000, tcp6: [Row("00000000000000000000000001000000:46A1", "0A", 0)]));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, Linux(Port, 1000, tcp6: [Row("00000000000000000000000000000000:46A1", "0A", 0)]));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, Linux(Port, 1000, tcp6: [Row("0000000000000000FFFF00000100007F:46A1", "0A", 0)]));

        // None of these could answer a local connection on that port.
        Assert.Equal(PortOwnerCheck.Listener.None, Linux(Port, 1000));
        Assert.Equal(PortOwnerCheck.Listener.None, Linux(Port, 1000, [Row("0100007F:46A2", "0A", 1001)])); // another port
        Assert.Equal(PortOwnerCheck.Listener.None, Linux(Port, 1000, [Row("0101A8C0:46A1", "0A", 1001)])); // bound to 192.168.1.1 alone
        Assert.Equal(PortOwnerCheck.Listener.None, Linux(Port, 1000, [Row("0100007F:46A1", "01", 1001)])); // an established connection, not a listener
    }

    private const uint Loopback = 0x0100007F;

    [Fact]
    public void WindowsRejectsForeignWildcardBesideChild()
    {
        const int Port = 41234;
        const int Child = 4321;

        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(Loopback, Port, Child), (0u, Port, 999)], Child, Port));
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(0u, Port, 999), (Loopback, Port, Child)], Child, Port));
        Assert.True(PortOwnerCheck.WindowsRowsOwnedBy([(Loopback, Port, Child), (0u, Port, Child)], Child, Port));
        Assert.True(PortOwnerCheck.WindowsRowsOwnedBy([(Loopback, Port, Child), (0u, Port + 1, 999)], Child, Port));

        // Any other process on 127.0.0.1 itself, or a wildcard listener while the child is not on loopback, still fails.
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(Loopback, Port, Child), (Loopback, Port, 999)], Child, Port));
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(0u, Port, Child), (0u, Port, 999)], Child, Port));
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(0u, Port, 999)], Child, Port));
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([], Child, Port));
        Assert.True(PortOwnerCheck.WindowsRowsOwnedBy([(0u, Port, Child)], Child, Port));
    }

    [Fact]
    public void LinuxCountsAForeignWildcardBesideTheChild()
    {
        // The child on 127.0.0.1 (inode 111) and another process on 0.0.0.0 (inode 222): both are listeners the
        // check requires the child to hold, so the foreign one fails it (LinuxOwns compares every inode).
        const int Port = 41170; // A0D2
        HashSet<string> seen = PortOwnerCheck.LinuxListenerSockets(
            [Header, SocketRow("0100007F:A0D2", "111"), SocketRow("00000000:A0D2", "222")], [Header], Port);
        Assert.Equal(["111", "222"], seen.Order());
        Assert.False(seen.All(new HashSet<string>(["111"]).Contains));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser,
            Linux(Port, 1000, [Row("0100007F:A0D2", "0A", 1000), Row("00000000:A0D2", "0A", 1001)]));
    }

    private static string SocketRow(string local, string inode) =>
        $"   0: {local} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0";

    [Fact]
    public void BackendCheckCountsIPv6Listeners()
    {
        const int Port = 41170; // A0D2
        HashSet<string> seen = PortOwnerCheck.LinuxListenerSockets(
            [Header, SocketRow("0100007F:A0D2", "111"), SocketRow("0100007F:A0D3", "999")],
            [Header, SocketRow("0000000000000000FFFF00000100007F:A0D2", "222"), SocketRow("00000000000000000000000000000000:A0D2", "333"),
             SocketRow("00000000000000000000000001000000:A0D2", "444")], // ::1 never receives a connection to 127.0.0.1
            Port);
        Assert.Equal(["111", "222", "333"], seen.Order());

        byte[] mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1];
        byte[] any = new byte[16];
        byte[] v6Loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        Assert.Equal(Loopback, PortOwnerCheck.AsIpv4Listener(mapped));
        Assert.Equal(0u, PortOwnerCheck.AsIpv4Listener(any));
        Assert.Null(PortOwnerCheck.AsIpv4Listener(v6Loopback));

        // Another program on ::ffff:127.0.0.1 next to the child fails the check, as it would on 127.0.0.1.
        const int Child = 4321;
        Assert.False(PortOwnerCheck.WindowsRowsOwnedBy([(Loopback, Port, Child), (PortOwnerCheck.AsIpv4Listener(mapped)!.Value, Port, 999)], Child, Port));
    }

    [Fact]
    public void DualStackChildCountsAsListener()
    {
        if (!PortOwnerCheck.IsSupported || !Socket.OSSupportsIPv6)
        {
            return;
        }

        // A dual-stack socket on :: receives connections to 127.0.0.1 and appears only in the IPv6 table.
        using var dual = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true };
        dual.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
        dual.Listen();
        int port = ((IPEndPoint)dual.LocalEndPoint!).Port;
        using (var client = new TcpClient(AddressFamily.InterNetwork))
        {
            client.Connect(IPAddress.Loopback, port);
        }

        Assert.True(PortOwnerCheck.IsListenerOwnedBy(Environment.ProcessId, port));
    }

    [Fact]
    public void NodeHeldByThisProcessIsOwn()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            bool canTell = PortOwnerCheck.IsSupported;
            Assert.Equal(canTell ? PortOwnerCheck.Listener.CurrentUser : PortOwnerCheck.Listener.Unknown, PortOwnerCheck.ListenerOwner(port));
            Assert.Equal(canTell, MoneroDiagnostics.IsOwnLocalNode($"http://127.0.0.1:{port}"));
            Assert.Equal(canTell, MoneroDiagnostics.IsOwnLocalNode($"http://localhost:{port}/"));
            Assert.False(LoopbackListeners.HeldByAnotherAccount(port));
        }
        finally
        {
            listener.Stop();
        }

        // The port is free now; fresh ports are tried if another listener took this one meanwhile.
        Assert.True(FreedPorts.HoldsForAFreedPort(port, p => !MoneroDiagnostics.IsOwnLocalNode($"http://127.0.0.1:{p}")));
        Assert.False(MoneroDiagnostics.IsOwnLocalNode("http://127.0.0.1")); // without an explicit port nothing is checked or trusted
        Assert.False(MoneroDiagnostics.IsOwnLocalNode("http://node.example:18081"));
        Assert.False(MoneroDiagnostics.IsOwnLocalNode(null));
    }
}
