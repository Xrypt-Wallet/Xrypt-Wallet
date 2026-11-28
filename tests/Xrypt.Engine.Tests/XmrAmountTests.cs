using System.Globalization;
using Xrypt.Engine.Money;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Checks that the send amount does not depend on the OS locale, using the inputs a culture-aware binding would turn
/// into sends ten to a hundred times too large.
/// </summary>
public class XmrAmountTests
{
    public static IEnumerable<object[]> Cultures => new[] { "en-US", "de-DE", "fr-FR", "hi-IN", "ar-SA", "" }.Select(c => new object[] { c });

    [Theory]
    [MemberData(nameof(Cultures))]
    public void TryParseIsCultureIndependent(string culture)
    {
        CultureInfo saved = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = culture.Length == 0 ? CultureInfo.InvariantCulture : new CultureInfo(culture);

            Assert.Equal(0.25m, Parse("0,25")); // a culture-aware binding gives 25 XMR on en-US
            Assert.Equal(1.5m, Parse("1,5"));   // and 15 XMR there
            Assert.Equal(0.5m, Parse("0.5"));   // and 5 XMR on de-DE or 0 on fr-FR
            Assert.Equal(0.25m, Parse("0.25"));
            Assert.Equal(1234.5m, Parse("1234.5"));
        }
        finally
        {
            CultureInfo.CurrentCulture = saved;
        }
    }

    [Theory]
    [InlineData("1,000", "1")]      // never one thousand, because the parse may only read too low
    [InlineData("1.000", "1")]
    [InlineData(".5", "0.5")]
    [InlineData("5.", "5")]
    [InlineData("  2.5  ", "2.5")]
    [InlineData("2.5 XMR", "2.5")]
    [InlineData("0.000000000001", "0.000000000001")] // one piconero
    [InlineData("18446744", "18446744")]
    public void TryParseAcceptsValidAmount(string typed, string expected) =>
        Assert.Equal(decimal.Parse(expected, CultureInfo.InvariantCulture), Parse(typed));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("0")]
    [InlineData("0.0")]
    [InlineData(".")]
    [InlineData("1,000.50")]           // two separators are rejected instead of guessed
    [InlineData("1.000.000")]
    [InlineData("1 000")]              // grouping with spaces
    [InlineData("1'000")]
    [InlineData("1_000")]
    [InlineData("-1")]
    [InlineData("+1")]
    [InlineData("1e3")]
    [InlineData("0x10")]
    [InlineData("0.0000000000001")]    // 13 decimals, below one piconero
    [InlineData("18446745")]           // above the representable maximum
    [InlineData("999999999")]
    public void TryParseRejectsInvalidAmount(string typed)
    {
        Assert.False(XmrAmount.TryParse(typed, out _, out string? error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Theory]
    [InlineData("1,000", true)]
    [InlineData("12.500", true)]
    [InlineData("100,250", true)]
    [InlineData("0,125", false)]  // a leading zero is never grouped
    [InlineData("1,5", false)]
    [InlineData("1,0000", false)]
    [InlineData("1000", false)]
    [InlineData("1,000 XMR", true)]
    public void LooksThousandsGroupedFlagsAmbiguousInput(string typed, bool ambiguous) =>
        Assert.Equal(ambiguous, XmrAmount.LooksThousandsGrouped(typed));

    [Fact]
    public void FormatUsesDotInEveryCulture()
    {
        CultureInfo saved = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            Assert.Equal("1234.5", XmrAmount.Format(1234.5m));
            Assert.Equal("0.000000000001", XmrAmount.Format(1UL));
        }
        finally
        {
            CultureInfo.CurrentCulture = saved;
        }
    }

    private static decimal Parse(string s)
    {
        Assert.True(XmrAmount.TryParse(s, out decimal v, out string? error), error);
        return v;
    }
}

public class BlockHeightTests
{
    [Theory]
    [InlineData("3150000", 3150000UL)]
    [InlineData("3,150,000", 3150000UL)]
    [InlineData("3.150.000", 3150000UL)] // the way a de-DE user types it
    [InlineData("3 150 000", 3150000UL)]
    [InlineData(" 42 ", 42UL)]
    [InlineData("0", 0UL)]
    [InlineData("1,000", 1000UL)]
    [InlineData("3'150'000", 3150000UL)]
    [InlineData("3\u202F150\u202F000", 3150000UL)] // fr-FR's group separator (narrow no-break space)
    [InlineData("3\u00A0150\u00A0000", 3150000UL)]
    public void TryParseAcceptsGroupedOrPlainHeight(string typed, ulong expected)
    {
        Assert.True(BlockHeight.TryParse(typed, out ulong h));
        Assert.Equal(expected, h);
    }

    [Theory]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("-5")]
    [InlineData("12a")]
    [InlineData("1e6")]
    [InlineData("9999999999999")] // 13 digits is not a plausible height
    [InlineData("3150000.0")]     // stripping would give 31,500,000, a height that hides every payment
    [InlineData("31,50,000")]     // groups of other sizes are rejected, not guessed
    [InlineData("3,150.000")]     // mixed separators
    [InlineData("3,150,00")]
    [InlineData(",150")]
    [InlineData("3,150,")]
    public void TryParseRejectsImplausibleHeight(string typed) => Assert.False(BlockHeight.TryParse(typed, out _));
}

public class RestoreHeightTests
{
    private static readonly DateTimeOffset Jan2024 = DateTimeOffset.FromUnixTimeSeconds(1704067200); // 2024-01-01T00:00Z

    [Theory]
    // Computed by hand from wallet2::get_approximate_blockchain_height as the latest fork block plus
    // (t - fork time) / 120 minus the per-network correction.
    [InlineData(MoneroNetwork.Mainnet, 3_051_325UL)]  // 2,689,608 + 395,317 - 33,600
    [InlineData(MoneroNetwork.Stagenet, 1_498_437UL)] // 1,151,720 + 395,317 - 48,600
    [InlineData(MoneroNetwork.Testnet, 2_384_035UL)]  // 1,983,520 + 427,115 - 26,600
    public void ApproximateTipMatchesWallet2(MoneroNetwork network, ulong expected) =>
        Assert.Equal(expected, RestoreHeights.ApproximateTip(network, Jan2024));

    [Fact]
    public void ApproximateTipAddsBlockPerTwoMinutes() =>
        Assert.Equal(720UL, RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Jan2024.AddDays(1)) - RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Jan2024));

    [Fact]
    public void ApproximateTipIsZeroBeforeGenesis() =>
        Assert.Equal(0UL, RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, DateTimeOffset.UnixEpoch));

    [Fact]
    public void ForNewSeedUsesTipBelowEstimate()
    {
        ulong tip = RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Jan2024) - 5_000;
        Assert.Equal(tip - RestoreHeights.SafetyMargin, RestoreHeights.ForNewSeed(tip, MoneroNetwork.Mainnet, Jan2024));
    }

    [Fact]
    public void ForNewSeedCapsFutureTip()
    {
        ulong estimate = RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Jan2024);
        Assert.Equal(estimate - RestoreHeights.SafetyMargin, RestoreHeights.ForNewSeed(99_999_999, MoneroNetwork.Mainnet, Jan2024));
    }

    [Fact]
    public void ForNewSeedUsesSmallRegtestTip()
    {
        Assert.Equal(1_000UL - RestoreHeights.SafetyMargin, RestoreHeights.ForNewSeed(1_000, MoneroNetwork.Mainnet, Jan2024));
        Assert.Equal(0UL, RestoreHeights.ForNewSeed(300, MoneroNetwork.Mainnet, Jan2024));
    }

    [Fact]
    public void IsBeyondPlausibleTipFlagsOnlyImpossibleHeights()
    {
        ulong estimate = RestoreHeights.ApproximateTip(MoneroNetwork.Mainnet, Jan2024);
        Assert.False(RestoreHeights.IsBeyondPlausibleTip(estimate, MoneroNetwork.Mainnet, Jan2024));
        Assert.False(RestoreHeights.IsBeyondPlausibleTip(estimate + 50_000, MoneroNetwork.Mainnet, Jan2024));
        Assert.True(RestoreHeights.IsBeyondPlausibleTip(estimate + RestoreHeights.UnverifiedTipSlack + RestoreHeights.SafetyMargin + 1, MoneroNetwork.Mainnet, Jan2024));
        Assert.True(RestoreHeights.IsBeyondPlausibleTip(99_999_999, MoneroNetwork.Mainnet, Jan2024));
        // A clock before genesis gives no estimate, so there is nothing to compare against and nothing is rejected.
        Assert.False(RestoreHeights.IsBeyondPlausibleTip(99_999_999, MoneroNetwork.Mainnet, DateTimeOffset.UnixEpoch));
    }
}
