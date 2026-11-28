using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks how far an open wallet's restore height may be raised: up to the node's tip, never past the clock
/// estimate (so a node claiming a far-future tip cannot hide payments), and not at all while the tip is unknown.</summary>
public sealed class RestoreHeightRaiseTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void HighestRaiseIsZeroForUnknownTip() =>
        Assert.Equal(0UL, RestoreHeights.HighestRaise(0, MoneroNetwork.Mainnet, Now));

    [Fact]
    public void HighestRaiseUsesTipBelowClock()
    {
        ulong clock = RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Now);
        Assert.Equal(clock - 10_000, RestoreHeights.HighestRaise(clock - 10_000, MoneroNetwork.Mainnet, Now));
        Assert.Equal(1_500UL, RestoreHeights.HighestRaise(1_500, MoneroNetwork.Mainnet, Now)); // a private test chain
    }

    [Theory]
    [InlineData(MoneroNetwork.Mainnet)]
    [InlineData(MoneroNetwork.Stagenet)]
    [InlineData(MoneroNetwork.Testnet)]
    public void HighestRaiseCapsFutureTipAtClock(MoneroNetwork network)
    {
        ulong clock = RestoreHeights.ApproximateTip(network, Now);
        Assert.Equal(clock, RestoreHeights.HighestRaise(clock + 500_000, network, Now));
        Assert.Equal(clock, RestoreHeights.HighestRaise(ulong.MaxValue, network, Now));
    }
}
