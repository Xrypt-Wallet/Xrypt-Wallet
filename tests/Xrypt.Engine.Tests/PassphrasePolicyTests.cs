using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Pins the fund-safety rule behind seed offsets: a generated seed never carries an offset, which would make a restore
/// derive a different and empty wallet, while an imported seed keeps exactly the offset the user typed.
/// </summary>
public class PassphrasePolicyTests
{
    [Theory]
    [InlineData("secret passphrase")]
    [InlineData("   spaced   ")]
    [InlineData("")]
    [InlineData(null)]
    public void ForSeedDropsOffsetForGeneratedSeed(string? typed)
    {
        // Even when an offset value lingers in the UI, a generated seed is stored with an empty offset; otherwise an
        // unlock would restore a different wallet from the one that was shown.
        Assert.Equal(string.Empty, PassphrasePolicy.ForSeed(wasGenerated: true, typed));
    }

    [Theory]
    [InlineData("passphrase", "passphrase")]
    [InlineData("  keep my spaces  ", "  keep my spaces  ")] // kept byte for byte, because whitespace matters
    [InlineData("CaseSensitive", "CaseSensitive")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void ForSeedKeepsImportedOffsetExactly(string? typed, string expected)
    {
        // The offset goes through cn_slow_hash as raw bytes, so trimming or case folding would open a different wallet
        // from the one the passphrase created elsewhere. It is kept byte for byte.
        Assert.Equal(expected, PassphrasePolicy.ForSeed(wasGenerated: false, typed));
    }

    [Theory]
    [InlineData("correct horse", "correct horse")]
    [InlineData("CaseSensitive!", "CaseSensitive!")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void ForNewSeedKeepsChosenPassphrase(string? chosen, string expected) =>
        Assert.Equal(expected, PassphrasePolicy.ForNewSeed(chosen));

    [Theory]
    [InlineData("", "", true)]                       // none
    [InlineData(null, null, true)]
    [InlineData("correct horse", "correct horse", true)]
    [InlineData("correct horse", "correct hors", false)]  // the two entries differ
    [InlineData("correct horse", "", false)]
    [InlineData("", "correct horse", false)]          // only one entry
    [InlineData(" leading", " leading", false)]       // cannot be seen on paper
    [InlineData("trailing ", "trailing ", false)]
    [InlineData("Inner  spaces ok", "Inner  spaces ok", true)]
    public void PassphraseProblemChecksMatchAndEdges(string? passphrase, string? confirmation, bool usable) =>
        Assert.Equal(usable, PassphrasePolicy.PassphraseProblem(passphrase, confirmation) is null);
}
