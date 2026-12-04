using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>
/// S3-01: a seed offset with a character above U+FFFF that Xrypt 1.0.2 or earlier stored still opens its wallet here,
/// but other Monero software restores a different wallet from it, so the program must say so instead of "restores
/// anywhere". An offset typed for a seed made elsewhere is refused with words about this program, not other wallets.
/// </summary>
public sealed class S301SeedOnlyHereTests
{
    private static readonly string Key = char.ConvertFromUtf32(0x1F511);

    [Fact]
    public void StoredOffsetAboveBmpRestoresDifferentlyElsewhere()
    {
        Assert.True(PassphrasePolicy.RestoresDifferentlyElsewhere("lantern " + Key));
        Assert.True(PassphrasePolicy.RestoresDifferentlyElsewhere(Key));
        Assert.False(PassphrasePolicy.RestoresDifferentlyElsewhere("lantern"));
        Assert.False(PassphrasePolicy.RestoresDifferentlyElsewhere("caf" + (char)0xE9 + " " + (char)0x4E2D));
        Assert.False(PassphrasePolicy.RestoresDifferentlyElsewhere(string.Empty));
        Assert.False(PassphrasePolicy.RestoresDifferentlyElsewhere(null));
    }

    [Fact]
    public void ImportedOffsetAboveBmpIsRefusedInWordsAboutThisProgram()
    {
        string? problem = PassphrasePolicy.ImportOffsetProblem("lantern " + Key);
        Assert.NotNull(problem);
        Assert.StartsWith("Xrypt cannot open a seed", problem, StringComparison.Ordinal);
        Assert.DoesNotContain("other Monero wallets", problem, StringComparison.Ordinal);
        Assert.Null(PassphrasePolicy.ImportOffsetProblem("lantern"));
    }
}
