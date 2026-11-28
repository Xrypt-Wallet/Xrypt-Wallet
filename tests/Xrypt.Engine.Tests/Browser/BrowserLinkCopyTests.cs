using System.Text;
using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the browser Copy request, which names an address, leaves the decision to the app and returns nothing.</summary>
public sealed class BrowserLinkCopyTests
{
    private const string Address = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    private static CompanionRequest? Parse(string json, CompanionCaller? via, out CompanionError? error) =>
        CompanionProtocol.Parse(Encoding.UTF8.GetBytes(json), via, out error);

    [Fact]
    public void ACopyRequestCarriesOneAddress()
    {
        CompanionRequest? r = Parse($$"""{"v":1,"id":"c1","type":"copy","address":"{{Address}}"}""", CompanionCaller.Chrome, out CompanionError? error);

        Assert.Null(error);
        Assert.Equal(new CompanionRequest("c1", CompanionRequestType.Copy, CompanionCaller.Chrome, Address: Address), r);
    }

    [Theory]
    [InlineData("")]
    [InlineData(",\"address\":\"nope\"")]
    [InlineData(",\"address\":\"monero:44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A?tx_amount=1\"")]
    [InlineData(",\"address\":\" 44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A\"")]
    [InlineData(",\"address\":\"44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A0123456789A\"")]
    public void AnythingButAPlainAddressIsRefused(string field)
    {
        Assert.Null(Parse("{\"v\":1,\"id\":\"c1\",\"type\":\"copy\"" + field + "}", CompanionCaller.Chrome, out CompanionError? error));
        Assert.Equal(CompanionErrors.BadRequest, error!.Code);
    }

    [Fact]
    public void TheLocalChannelKeepsTheAddress()
    {
        var request = new CompanionRequest("c1", CompanionRequestType.Copy, CompanionCaller.Firefox, Address: Address);
        CompanionRequest? back = CompanionProtocol.Parse(CompanionProtocol.Serialize(request), via: null, out _);
        Assert.Equal(request, back);
    }

    [Fact]
    public void OnlyAnOkComesBackWhateverTheAppAdds()
    {
        var request = new CompanionRequest("a", CompanionRequestType.Copy, CompanionCaller.Chrome, Address: Address);
        byte[]? reply = CompanionProtocol.RebuildReply(Encoding.UTF8.GetBytes($$"""{"v":1,"id":"a","ok":true,"address":"{{Address}}"}"""), request);
        Assert.Equal("""{"v":1,"id":"a","ok":true}""", Encoding.UTF8.GetString(reply!));
    }

    [Fact]
    public void ALinkCanNeverAskForACopy()
    {
        var request = new CompanionRequest("a", CompanionRequestType.Copy, CompanionCaller.Link, Address: Address);
        Assert.Equal(CompanionAccessDecision.NotConnected, CompanionAccess.Decide(request, ["chrome", "firefox"]));
        Assert.Equal(CompanionAccessDecision.Allow, CompanionAccess.Decide(request with { Via = CompanionCaller.Chrome }, ["chrome"]));
    }
}
