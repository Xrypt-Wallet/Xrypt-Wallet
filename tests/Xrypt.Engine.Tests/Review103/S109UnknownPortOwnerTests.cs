using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S1-09: a Tor port the program could not hold, whose listener's account cannot be read, counted as "not another
/// account", so no lock followed. It now counts as taken when a second read cannot tell either.
/// </summary>
public sealed class S109UnknownPortOwnerTests
{
    private static Func<int, PortOwnerCheck.Listener> Reads(params PortOwnerCheck.Listener[] answers)
    {
        int i = 0;
        return _ => answers[Math.Min(i++, answers.Length - 1)];
    }

    [Fact]
    public void AnOwnerUnknownTwiceCountsAsAnotherAccount() =>
        Assert.True(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.Unknown, PortOwnerCheck.Listener.Unknown)));

    [Fact]
    public void AnOwnerReadOnTheSecondTryDecides()
    {
        Assert.False(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.Unknown, PortOwnerCheck.Listener.CurrentUser)));
        Assert.True(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.Unknown, PortOwnerCheck.Listener.OtherUser)));
        Assert.False(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.Unknown, PortOwnerCheck.Listener.None)));
    }

    [Fact]
    public void KnownOwnersAreAsBefore()
    {
        Assert.True(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.OtherUser)));
        Assert.False(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.CurrentUser)));
        Assert.False(LoopbackListeners.HeldByAnotherAccount(9050, Reads(PortOwnerCheck.Listener.None)));
    }
}
