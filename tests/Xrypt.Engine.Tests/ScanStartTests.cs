using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the suggested restore height, which must never pass an unspent coin.</summary>
public sealed class ScanStartTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 21, 0, 0, 0, TimeSpan.Zero);
    private const ulong Tip = 3_000_000;
    private const ulong Current = 1_000_000;

    private static WalletScan Scan(params ulong[] unspent) =>
        new(Tip - 1, unspent, [], 0, HasUnconfirmedSend: false, new Dictionary<uint, uint>(), IsConsistent: true);

    private static ScanStart Suggest(WalletScan scan, ulong current = Current, ulong tip = Tip) =>
        RestoreHeights.ForUnspent(scan, current, tip, MoneroNetwork.Mainnet, Now);

    private static ScanStart At(ulong height) => new(ScanStartKind.Suggested, height);

    [Fact]
    public void StartsOneMarginBelowOldestUnspentCoin()
    {
        // The order of the coins, and so the account each belongs to, does not matter.
        Assert.Equal(At(1_999_280), Suggest(Scan(2_900_000, 2_000_000, 2_500_000)));
    }

    [Fact]
    public void GainBelowTwoWeeksIsNotSuggested()
    {
        ulong enough = Current + RestoreHeights.MinimumGain + RestoreHeights.SafetyMargin;
        Assert.Equal(At(Current + RestoreHeights.MinimumGain), Suggest(Scan(enough)));
        Assert.Equal(ScanStartKind.NothingToGain, Suggest(Scan(enough - 1)).Kind);
        Assert.Equal(ScanStartKind.NothingToGain, Suggest(Scan(Current - 5)).Kind);
        Assert.Equal(ScanStartKind.NothingToGain, Suggest(Scan(3), current: 0).Kind); // below the margin, no underflow
    }

    [Fact]
    public void WalletWithoutUnspentCoinGetsNone() => Assert.Equal(new ScanStart(ScanStartKind.NoCoins), Suggest(Scan()));

    [Fact]
    public void CoinWithoutHeightOrInconsistentListGetsNone()
    {
        Assert.Equal(new ScanStart(ScanStartKind.Unclear), Suggest(Scan(2_000_000, 0)));
        Assert.Equal(new ScanStart(ScanStartKind.Unclear), Suggest(Scan(2_000_000) with { IsConsistent = false }));
    }

    [Fact]
    public void UnfinishedScanOrUnknownTipGetsNone()
    {
        Assert.Equal(ScanStartKind.NotSynced, Suggest(Scan(2_000_000), tip: 0).Kind);
        Assert.Equal(ScanStartKind.NotSynced, Suggest(Scan(2_000_000) with { Height = Tip - 2 }).Kind);
        Assert.Equal(ScanStartKind.Suggested, Suggest(Scan(2_000_000) with { Height = Tip - 1 }).Kind);
    }

    [Fact]
    public void PaymentInTheMarginGetsNone()
    {
        // The coins it spent become unspent again if the payment falls out of the pool or its block is replaced.
        Assert.Equal(ScanStartKind.RecentSend, Suggest(Scan(2_000_000) with { HasUnconfirmedSend = true }).Kind);
        ulong settled = Tip - 1 - RestoreHeights.SafetyMargin;
        Assert.Equal(ScanStartKind.RecentSend, Suggest(Scan(2_000_000) with { LastSend = settled + 1 }).Kind);
        Assert.Equal(ScanStartKind.Suggested, Suggest(Scan(2_000_000) with { LastSend = settled }).Kind);
    }

    [Fact]
    public void LyingTipCannotPassTheClock()
    {
        // The node claims a chain far longer than the clock allows, and a coin in it.
        ulong clock = RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Now);
        WalletScan forged = Scan(clock + 900_000) with { Height = clock + 1_000_000 };
        Assert.Equal(At(clock - RestoreHeights.SafetyMargin), Suggest(forged, tip: clock + 1_000_000));

        // A node that claims a short chain only lowers the suggestion.
        Assert.Equal(At(1_500_000 - RestoreHeights.SafetyMargin), Suggest(Scan(2_000_000), tip: 1_500_000));
    }
}
