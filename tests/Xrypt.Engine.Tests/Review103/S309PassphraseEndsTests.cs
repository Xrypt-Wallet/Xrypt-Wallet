using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S3-09: a new seed passphrase cannot begin or end with an invisible character (a zero-width space, a direction
/// mark, a byte order mark, a soft hyphen, a control character), which a paste can bring along and which does not show
/// when the passphrase is written down.</summary>
public class S309PassphraseEndsTests
{
    [Theory]
    [InlineData("\u200Bcorrect horse")]
    [InlineData("correct horse\u200E")]
    [InlineData("\uFEFFcorrect horse")]
    [InlineData("correct horse\u00AD")]
    [InlineData("correct horse\u0007")]
    [InlineData("correct horse\U000E0001")]
    public void InvisibleEndsAreRefused(string passphrase)
    {
        string? problem = PassphrasePolicy.PassphraseProblem(passphrase, passphrase);
        Assert.NotNull(problem);
        Assert.Contains("invisible character", problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("correct horse")]
    [InlineData("caf\u00E9 \u00FCber")]
    [InlineData("in\u200Bside")] // only the ends are refused
    public void VisibleEndsAreAccepted(string passphrase) =>
        Assert.Null(PassphrasePolicy.PassphraseProblem(passphrase, passphrase));
}
