using System.Globalization;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks the macOS listener lookup on lines laid out as the printf calls of Apple's netstat print them with
/// <c>-anv -p tcp</c> (network_cmds, netstat.tproj/inet.c and main.c), so that nothing here needs a Mac.
/// </summary>
public class MacListenersTests
{
    private const int Port = 18081;
    private const int Child = 4242;

    private static readonly string[] Header =
    [
        "Active Internet connections (including servers)",
        "Proto Recv-Q Send-Q  Local Address                                 Foreign Address                               (state)     rhiwat  shiwat          process:pid  state  options           gencnt    flags   flags1 usecnt rtncnt fltrs",
    ];

    private static string Row(string proto, string local, string state, string name, int pid, string foreign = "*.*") =>
        string.Create(CultureInfo.InvariantCulture,
            $"{proto,-5} {0,6} {0,6}  {local,-45} {foreign,-45} {state,-11} {131072,7} {131072,7} {name,16}:{pid,-6} {0x0100:x5} {0x00000008:x8} {0x0a3f:x16} {0:x8} {0:x8} {1,6} {0,6} {0:x6}");

    private static List<string> Lines(params string[] rows) => [.. Header, .. rows];

    // Lines copied from a real macOS 15 runner (GitHub Actions), where the pid is a column of its own.
    private static readonly string[] Macos15 =
    [
        "Active Internet connections (including servers)",
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat    pid   epid state    options           gencnt    flags   flags1 usecnt rtncnt fltrs",
        "tcp4       0      0  127.0.0.1.49434        *.*                    LISTEN                 0            0  131072  131072   5565      0 00000 00000006 00000000000017a4 00000000 00000900      1      0 000000",
        "tcp4       0      0  *.22                   *.*                    LISTEN                 0            0  131072  131072      1      0 00180 00000006 0000000000000084 00000000 00000900      1      0 000000",
        "tcp6       0      0  *.22                   *.*                    LISTEN                 0            0  131072  131072      1      0 00180 00000006 0000000000000083 00000000 00000800      1      0 000000",
    ];

    [Fact]
    public void ThePidIsReadFromTheRealMacOs15Layout()
    {
        Assert.Equal([5565], MacListeners.ListenerPids(Macos15, 49434));
        Assert.True(MacListeners.OnlyListenerIs(Macos15, 49434, 5565));
        Assert.False(MacListeners.OnlyListenerIs(Macos15, 49434, 1));
        Assert.Equal([1, 1], MacListeners.ListenerPids(Macos15, 22)); // the wildcard rows, IPv4 and IPv6
        Assert.True(MacListeners.OnlyListenerIs(Macos15, 22, 1));
        Assert.Empty(MacListeners.ListenerPids(Macos15, 49435));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, MacListeners.ListenerOwner(Macos15, 49434, 501, pid => pid == 5565 ? 501u : 0u));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, MacListeners.ListenerOwner(Macos15, 22, 501, pid => pid == 1 ? 0u : 501u));
    }

    [Fact]
    public void ThePidIsReadFromAListenerOnLoopback()
    {
        List<string> lines = Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monero-wallet-r", Child));
        Assert.Equal([Child], MacListeners.ListenerPids(lines, Port));
        Assert.True(MacListeners.OnlyListenerIs(lines, Port, Child));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child + 1));
    }

    [Fact]
    public void WildcardAndIpv6ListenersAreCountedBecauseTheySeeTheConnectionToo()
    {
        List<string> lines = Lines(
            Row("tcp4", "127.0.0.1.18081", "LISTEN", "monero-wallet-r", Child),
            Row("tcp46", "*.18081", "LISTEN", "other", 777),
            Row("tcp6", "::1.18081", "LISTEN", "other", 778));
        Assert.Equal([Child, 777, 778], MacListeners.ListenerPids(lines, Port));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child));

        List<string> own = Lines(
            Row("tcp4", "127.0.0.1.18081", "LISTEN", "monero-wallet-r", Child),
            Row("tcp6", "::1.18081", "LISTEN", "monero-wallet-r", Child));
        Assert.True(MacListeners.OnlyListenerIs(own, Port, Child));
    }

    [Fact]
    public void AnotherProcessHoldingThePortMeansTheChildIsNotItsOwner()
    {
        // The hijack: another process bound first, the child could not and is gone, so it owns nothing.
        List<string> lines = Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "evil", 999));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child));
        Assert.False(MacListeners.OnlyListenerIs(Lines(), Port, Child)); // nothing at all listens
    }

    [Fact]
    public void OnlyListeningSocketsOnTheSamePortAndReachableAddressesCount()
    {
        List<string> lines = Lines(
            Row("tcp4", "127.0.0.1.18081", "LISTEN", "monero-wallet-r", Child),
            Row("tcp4", "127.0.0.1.50000", "ESTABLISHED", "other", 500, "127.0.0.1.18081"), // a client of the port
            Row("tcp4", "127.0.0.1.18082", "LISTEN", "other", 501),
            Row("tcp4", "127.0.0.1.8081", "LISTEN", "other", 502), // 8081 is not a match for 18081
            Row("tcp4", "192.168.1.5.18081", "LISTEN", "other", 503), // an address a connection to 127.0.0.1 never reaches
            Row("tcp4", "127.0.0.1.18081", "TIME_WAIT", "other", 504));
        Assert.Equal([Child], MacListeners.ListenerPids(lines, Port));
    }

    [Fact]
    public void AProcessNameWithSpacesOrColonsDoesNotShiftThePid()
    {
        List<string> lines = Lines(
            Row("tcp4", "127.0.0.1.18081", "LISTEN", "Google Chrome H", 700),
            Row("tcp4", "*.18081", "LISTEN", "a:12 b:3", 701));
        Assert.Equal([700, 701], MacListeners.ListenerPids(lines, Port));
    }

    [Fact]
    public void AListenerWhosePidCannotBeReadIsNeverTheChildAndIsAnotherAccount()
    {
        string noPid = "tcp4       0      0  127.0.0.1.18081                               *.*                                           LISTEN";
        List<string> lines = Lines(noPid);
        Assert.Equal([0], MacListeners.ListenerPids(lines, Port));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, MacListeners.ListenerOwner(lines, Port, 501, _ => 501));
    }

    [Fact]
    public void ListenerOwnerSortsListenersByAccount()
    {
        uint me = 501;
        uint? Uid(int pid) => pid switch { 10 => 501, 20 => 502, 30 => null, _ => 0 };

        Assert.Equal(PortOwnerCheck.Listener.None, MacListeners.ListenerOwner(Lines(), Port, me, Uid));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser,
            MacListeners.ListenerOwner(Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monerod", 10)), Port, me, Uid));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser,
            MacListeners.ListenerOwner(Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monerod", 20)), Port, me, Uid));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, MacListeners.ListenerOwner(
            Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monerod", 10), Row("tcp46", "*.18081", "LISTEN", "other", 20)), Port, me, Uid));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser, // an account that cannot be read counts as another's
            MacListeners.ListenerOwner(Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monerod", 30)), Port, me, Uid));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, MacListeners.ListenerOwner(
            Lines(Row("tcp4", "127.0.0.1.18081", "LISTEN", "monerod", 10), Row("tcp6", "::1.18081", "LISTEN", "monerod", 10)), Port, me, Uid));
    }

    [Theory]
    [InlineData("127.0.0.1.18081", "127.0.0.1", 18081)]
    [InlineData("*.8080", "*", 8080)]
    [InlineData("::1.8080", "::1", 8080)]
    [InlineData("fe80::1%lo0.1234", "fe80::1%lo0", 1234)]
    public void LocalAddressesSplitAtTheLastDot(string local, string host, int port)
    {
        Assert.True(MacListeners.TryParseLocal(local, out string h, out int p));
        Assert.Equal(host, h);
        Assert.Equal(port, p);
    }

    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("127.0.0.1.")]
    [InlineData("127.0.0.1.http")]
    public void UnreadableLocalAddressesAreRefused(string local) => Assert.False(MacListeners.TryParseLocal(local, out _, out _));

    [Fact]
    public void TheRealNetstatAndPsOnAMacSeeAListenerOfThisProcess()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return; // the system tools this reads exist only there; CI runs it on a Mac
        }

        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;

        List<string>? lines = MacListeners.ReadNetstat();
        Assert.NotNull(lines);
        Assert.True(MacListeners.OnlyListenerIs(lines, port, Environment.ProcessId),
            "netstat did not show this process as the only listener on port " + port + ":" + Environment.NewLine + string.Join(Environment.NewLine, lines.Where(l => l.Contains("LISTEN", StringComparison.Ordinal))));
        Assert.False(MacListeners.OnlyListenerIs(lines, port, Environment.ProcessId + 1));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, MacListeners.ListenerOwner(lines, port, SessionSweeper.EffectiveUid(), MacListeners.UidOf));

        Assert.True(PortOwnerCheck.IsListenerOwnedBy(Environment.ProcessId, port));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, PortOwnerCheck.ListenerOwner(port));

        listener.Stop();
        Assert.Equal(PortOwnerCheck.Listener.None, PortOwnerCheck.ListenerOwner(port));
        Assert.False(PortOwnerCheck.IsListenerOwnedBy(Environment.ProcessId, port));
    }

    [Fact]
    public void TheCheckIsAvailableOnMacOsAndStillRefusesWhereNothingReadsTheTable()
    {
        Assert.Equal(OperatingSystem.IsLinux() || OperatingSystem.IsWindows() || OperatingSystem.IsMacOS(), PortOwnerCheck.IsSupported);
        Assert.False(PortOwnerCheck.IsTrusted(null));
    }
}
