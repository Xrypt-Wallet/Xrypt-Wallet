using System.Globalization;
using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// OH2-02: in the process:pid layout of netstat, a process name such as "00000 00000000 x" made the receive
/// high-water mark (rhiwat, which the socket's owner sets with SO_RCVBUF) read as the pid, so another account's
/// listener passed as the child's. The pid is now found only from the fixed fields that end the row.
/// </summary>
public sealed class OH202MacParserTests
{
    private const int Port = 18081;
    private const int Child = 4242;

    private static readonly string Header =
        "Proto Recv-Q Send-Q  Local Address                                 Foreign Address                               (state)     rhiwat  shiwat          process:pid  state  options           gencnt    flags   flags1 usecnt rtncnt fltrs";

    private static string Row(int rhiwat, string name, int pid) =>
        string.Create(CultureInfo.InvariantCulture,
            $"tcp4  {0,6} {0,6}  {"127.0.0.1.18081",-45} {"*.*",-45} {"LISTEN",-11} {rhiwat,7} {131072,7} {name,16}:{pid,-6} {0x0100:x5} {0x00000008:x8} {0x0a3f:x16} {0:x8} {0:x8} {1,6} {0,6} {0:x6}");

    [Fact]
    public void ACraftedNameDoesNotMakeTheReceiveMarkThePid()
    {
        List<string> lines = ["Active Internet connections (including servers)", Header, Row(Child, "00000 00000000 x", 999)];
        Assert.Equal([999], MacListeners.ListenerPids(lines, Port));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child));
        Assert.Equal(PortOwnerCheck.Listener.OtherUser,
            MacListeners.ListenerOwner(lines, Port, 501, pid => pid == Child ? 501u : 0u));
    }

    [Fact]
    public void ARowWithAnotherNumberOfTrailingFieldsGivesAnUnknownPid()
    {
        string extra = Row(131072, "monero-wallet-r", Child) + " 000000";
        string fewer = Row(131072, "monero-wallet-r", Child)[..^7];
        List<string> lines = [Header, extra, fewer];
        Assert.Equal([0, 0], MacListeners.ListenerPids(lines, Port));
        Assert.False(MacListeners.OnlyListenerIs(lines, Port, Child));
    }

    [Fact]
    public void TheUsualRowStillGivesThePid()
    {
        List<string> lines = [Header, Row(131072, "monero-wallet-r", Child), Row(Child, "Google Chrome H", 700)];
        Assert.Equal([Child, 700], MacListeners.ListenerPids(lines, Port));
    }
}
