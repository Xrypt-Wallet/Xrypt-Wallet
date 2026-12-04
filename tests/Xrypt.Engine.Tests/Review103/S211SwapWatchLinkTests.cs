using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S2-11: the clipboard swap watch recognizes the address in a monero: link that the strict parser refuses
/// (a payment ID, a repeated parameter, a fragment), because another wallet may still pay it.</summary>
public class S211SwapWatchLinkTests
{
    private const string Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private static string Address(int seed) =>
        "4" + new string(Enumerable.Range(0, 94).Select(i => Alphabet[(i * 7 + seed * 13) % Alphabet.Length]).ToArray());

    [Theory]
    [InlineData("monero:{0}?tx_payment_id=0123456789abcdef")]
    [InlineData("monero:{0}?tx_amount=1&tx_amount=2")]
    [InlineData("monero:{0}#x")]
    [InlineData("MONERO://{0}?tx_amount=abc")]
    public void RefusedLinkToAnotherAddressIsASwap(string link)
    {
        string ours = Address(1), theirs = Address(2);
        string now = string.Format(System.Globalization.CultureInfo.InvariantCulture, link, theirs);
        Assert.Null(MoneroUri.TryParse(now, out _)); // the strict parser refuses it
        Assert.True(MoneroAddress.IsSwap(ours, now));
    }

    [Fact]
    public void SameAddressInARefusedLinkIsNoSwap()
    {
        string ours = Address(1);
        Assert.False(MoneroAddress.IsSwap(ours, "monero:" + ours + "?tx_payment_id=0123456789abcdef"));
        Assert.False(MoneroAddress.IsSwap(ours, "monero:not-an-address?x=1"));
        Assert.Null(MoneroAddress.AddressIn("monero:" + Address(2) + "?tx_payment_id=0123456789abcdef")); // paying stays strict
    }
}
