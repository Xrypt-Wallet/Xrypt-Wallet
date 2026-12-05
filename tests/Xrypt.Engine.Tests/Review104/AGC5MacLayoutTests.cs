using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity C5: netstat output whose rows the macOS parser could not read (a future layout with its columns
/// moved) read as "nobody listens", so the Tor port guard did not lock the profile when another account had taken a
/// port. Without the column header the rows are read by, no listener now means unknown, which the guard refuses.</summary>
public class AGC5MacLayoutTests
{
    private const int Port = 9050;

    private const string KnownHeader =
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rxbytes      txbytes  rhiwat  shiwat    pid   epid state    options           gencnt    flags   flags1 usecnt rtncnt fltrs";

    // The same socket as a layout with the state first and the addresses later would print it.
    private static readonly string[] MovedColumns =
    [
        "Active Internet connections (including servers)",
        "State       Proto  Local Address          Foreign Address        Recv-Q Send-Q    pid",
        "LISTEN      tcp4   127.0.0.1.9050         *.*                    0      0         777",
    ];

    [Fact]
    public void AnUnknownLayoutGivesAnUnknownOwner()
    {
        Assert.Empty(MacListeners.ListenerPids(MovedColumns, Port));
        Assert.Equal(PortOwnerCheck.Listener.Unknown, MacListeners.ListenerOwner(MovedColumns, Port, 501, _ => 501u));
    }

    [Fact]
    public void NoOutputAtAllGivesAnUnknownOwner() =>
        Assert.Equal(PortOwnerCheck.Listener.Unknown, MacListeners.ListenerOwner([], Port, 501, _ => 501u));

    [Fact]
    public void TheTorPortGuardTreatsAnUnknownLayoutAsTaken() =>
        Assert.True(LoopbackListeners.HeldByAnotherAccount(Port, port => MacListeners.ListenerOwner(MovedColumns, port, 501, _ => 501u)));

    [Fact]
    public void TheKnownLayoutWithNothingOnThePortIsStillNone()
    {
        string[] lines =
        [
            "Active Internet connections (including servers)",
            KnownHeader,
            "tcp4       0      0  127.0.0.1.49434        *.*                    LISTEN                 0            0  131072  131072   5565      0 00000 00000006 00000000000017a4 00000000 00000900      1      0 000000",
        ];

        Assert.Equal(PortOwnerCheck.Listener.None, MacListeners.ListenerOwner(lines, Port, 501, _ => 501u));
        Assert.Equal(PortOwnerCheck.Listener.None, MacListeners.ListenerOwner(["Active Internet connections (including servers)", KnownHeader], Port, 501, _ => 501u));
        Assert.False(LoopbackListeners.HeldByAnotherAccount(Port, port => MacListeners.ListenerOwner(lines, port, 501, _ => 501u)));
        Assert.Equal(PortOwnerCheck.Listener.CurrentUser, MacListeners.ListenerOwner(lines, 49434, 501, pid => pid == 5565 ? 501u : 0u));
    }
}
