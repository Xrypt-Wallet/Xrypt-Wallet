using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers monero: payment links as the Receive tab builds them and the Send tab reads them.</summary>
public class MoneroUriTests
{
    private const string Address = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    [Fact]
    public void BareAddressRoundTrips()
    {
        string uri = MoneroUri.Build(new MoneroPaymentRequest(Address));
        Assert.Equal("monero:" + Address, uri);
        Assert.Equal(new MoneroPaymentRequest(Address), MoneroUri.TryParse(uri, out _));
    }

    [Fact]
    public void AllFieldsRoundTripEscaped()
    {
        var request = new MoneroPaymentRequest(Address, 1.25m, "Rent & utilities, July", "Alice Ö");
        string uri = MoneroUri.Build(request);

        Assert.Equal($"monero:{Address}?tx_amount=1.25&tx_description=Rent%20%26%20utilities%2C%20July&recipient_name=Alice%20%C3%96", uri);
        Assert.Equal(request, MoneroUri.TryParse(uri, out string? problem));
        Assert.Null(problem);
    }

    [Theory]
    [InlineData("monero:{0}?tx_amount=0.000000000001", "0.000000000001")]
    [InlineData("MONERO:{0}?TX_AMOUNT=12", "12")]
    [InlineData("monero://{0}?tx_amount=3.5&unknown=x", "3.5")]
    [InlineData("  monero:{0}?tx_description=a+b&tx_amount=2  ", "2")]
    public void HarmlessVariantsAreAccepted(string template, string amount)
    {
        MoneroPaymentRequest? r = MoneroUri.TryParse(string.Format(System.Globalization.CultureInfo.InvariantCulture, template, Address), out string? problem);
        Assert.Null(problem);
        Assert.Equal(Address, r!.Address);
        Assert.Equal(decimal.Parse(amount, System.Globalization.CultureInfo.InvariantCulture), r.Amount);
    }

    [Theory]
    [InlineData("bitcoin:1abc")]
    [InlineData(Address)]
    [InlineData("monero:")]
    [InlineData("monero:?tx_amount=1")]
    [InlineData("monero:" + Address + "?tx_amount=abc")]
    [InlineData("monero:" + Address + "?tx_amount=-1")]
    [InlineData("monero:" + Address + "?tx_amount=0")]
    [InlineData("monero:" + Address + "?tx_amount=1,5")]
    [InlineData("monero:" + Address + "?tx_payment_id=0123456789abcdef")]
    [InlineData("monero:" + Address + ";" + Address + "?tx_amount=1;2")]
    public void UnpayableLinksAreRejected(string uri)
    {
        Assert.Null(MoneroUri.TryParse(uri, out string? problem));
        Assert.False(string.IsNullOrEmpty(problem));
    }

    /// <summary>Checks that a repeated amount, description, name or payment id is rejected, because readers disagree on
    /// which copy wins, and that a fragment is rejected, because other readers cut the link there. A repeated unknown
    /// parameter changes nothing and still passes.</summary>
    [Theory]
    [InlineData("monero:" + Address + "?tx_amount=1&tx_amount=100")]
    [InlineData("monero:" + Address + "?TX_AMOUNT=1&tx_amount=1")]
    [InlineData("monero:" + Address + "?tx_description=Rent&tx_description=Deposit")]
    [InlineData("monero:" + Address + "?recipient_name=Alice&recipient_name=Bob")]
    [InlineData("monero:" + Address + "?tx_payment_id=&tx_payment_id=")]
    [InlineData("monero:" + Address + "?tx_description=Rent#&tx_amount=100")]
    [InlineData("monero:" + Address + "#x")]
    public void RepeatedParameterOrFragmentIsRejected(string uri)
    {
        Assert.Null(MoneroUri.TryParse(uri, out string? problem));
        Assert.False(string.IsNullOrEmpty(problem));
    }

    [Fact]
    public void RepeatedUnknownParameterIsIgnored() =>
        Assert.Equal(new MoneroPaymentRequest(Address, 2m), MoneroUri.TryParse("monero:" + Address + "?x=1&x=2&tx_amount=2", out _));

    [Fact]
    public void IsUriDetectsLink()
    {
        Assert.True(MoneroUri.IsUri(" monero:" + Address));
        Assert.True(MoneroUri.IsUri("Monero:" + Address));
        Assert.False(MoneroUri.IsUri(Address));
        Assert.False(MoneroUri.IsUri(null));
    }

    [Fact]
    public void BuildOmitsZeroOrMissingAmount()
    {
        Assert.Equal("monero:" + Address, MoneroUri.Build(new MoneroPaymentRequest(Address, 0m, "  ")));
    }

    [Theory]
    [InlineData("Rent%0AOpened%20from%20your%20bank", "Rent Opened from your bank")] // a line break cannot fake a second line
    [InlineData("Rent%E2%80%AE%20yaP", "Rent yaP")]                                  // and a right-to-left override cannot reverse the note
    [InlineData("a%E2%80%A8b%E2%80%8Bc%EF%BB%BF", "a bc")]                           // line separator, zero-width space, BOM
    [InlineData("%F3%A0%81%81tag", "tag")]                                           // a tag character (outside the BMP)
    public void DecodedNoteDropsHiddenCharacters(string encoded, string shown)
    {
        MoneroPaymentRequest? request = MoneroUri.TryParse($"monero:{Address}?tx_description={encoded}&recipient_name={encoded}", out _);
        Assert.Equal(shown, request!.Description);
        Assert.Equal(shown, request.RecipientName);
    }

    [Fact]
    public void LongNoteIsCutOnCharacterBoundary()
    {
        string emoji = string.Concat(Enumerable.Repeat("%F0%9F%98%80", 300)); // 600 UTF-16 units
        MoneroPaymentRequest? request = MoneroUri.TryParse($"monero:{Address}?tx_description={emoji}&recipient_name={new string('n', 4000)}", out _);

        Assert.True(request!.Description.Length <= MoneroUri.MaxDescriptionLength);
        Assert.EndsWith("...", request.Description);
        Assert.False(char.IsHighSurrogate(request.Description[^4]));
        Assert.Equal(MoneroUri.MaxRecipientLength, request.RecipientName.Length);
    }
}
