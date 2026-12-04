using Xrypt.Engine.Memory;
using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S6-12: pins the behaviour that PUBLIC-API.md now states, so the document and the code cannot drift apart
/// again unnoticed.</summary>
public class S612PublicApiStatementsTests
{
    private const string Address = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    [Fact]
    public void FromPasswordClearsTheCallersArray()
    {
        char[] typed = "main-password-123".ToCharArray();
        using PinnedSecret pw = PinnedSecret.FromPassword(typed);
        Assert.All(typed, c => Assert.Equal('\0', c));
        Assert.True(pw.Length > 0);
    }

    [Fact]
    public void OnlyANonEmptyPaymentIdIsRefused()
    {
        Assert.NotNull(MoneroUri.TryParse("monero:" + Address + "?tx_payment_id=", out _));
        Assert.Null(MoneroUri.TryParse("monero:" + Address + "?tx_payment_id=0123456789abcdef", out string? problem));
        Assert.NotNull(problem);
    }

    [Fact]
    public void OnlyKnownParametersMayNotRepeat()
    {
        Assert.NotNull(MoneroUri.TryParse("monero:" + Address + "?other=1&other=2", out _));
        Assert.Null(MoneroUri.TryParse("monero:" + Address + "?tx_description=a&tx_description=b", out _));
    }
}
