using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the channel answering browsers only after the user connects them, while a link hand-off always works.</summary>
public sealed class CompanionAccessTests
{
    private static CompanionRequest R(CompanionRequestType type, CompanionCaller via) => new("a", type, via);

    [Theory]
    [InlineData(CompanionRequestType.Status)]
    [InlineData(CompanionRequestType.Show)]
    [InlineData(CompanionRequestType.Pay)]
    [InlineData(CompanionRequestType.Receive)]
    public void OffByDefaultForEveryBrowserCommand(CompanionRequestType type)
    {
        Assert.Equal(CompanionAccessDecision.NotConnected, CompanionAccess.Decide(R(type, CompanionCaller.Chrome), []));
        Assert.Equal(CompanionAccessDecision.NotConnected, CompanionAccess.Decide(R(type, CompanionCaller.Firefox), []));
    }

    [Fact]
    public void AConnectedBrowserIsAnsweredAndOnlyThatOne()
    {
        string[] connected = ["chrome"];
        Assert.Equal(CompanionAccessDecision.Allow, CompanionAccess.Decide(R(CompanionRequestType.Receive, CompanionCaller.Chrome), connected));
        Assert.Equal(CompanionAccessDecision.NotConnected, CompanionAccess.Decide(R(CompanionRequestType.Status, CompanionCaller.Firefox), connected));
    }

    [Theory]
    [InlineData(CompanionRequestType.Pay)]
    [InlineData(CompanionRequestType.Show)]
    public void ALinkHandOffWorksWithoutAnyBrowser(CompanionRequestType type) =>
        Assert.Equal(CompanionAccessDecision.Allow, CompanionAccess.Decide(R(type, CompanionCaller.Link), []));

    [Theory]
    [InlineData(CompanionRequestType.Status)]
    [InlineData(CompanionRequestType.Receive)]
    public void ALinkCanNeverAskForStateOrAddresses(CompanionRequestType type) =>
        Assert.Equal(CompanionAccessDecision.NotConnected, CompanionAccess.Decide(R(type, CompanionCaller.Link), ["chrome", "firefox"]));

    [Fact]
    public void TheNewRefusalIsAKnownCode() => Assert.Contains(CompanionErrors.NotConnected, CompanionErrors.All);
}

/// <summary>Covers pairing, where the app asks once about a connected browser's extension and remembers the
/// answer.</summary>
public sealed class BrowserLinkPairingTests
{
    private static readonly string[] Chrome = ["chrome"];
    private static readonly string ChromeKey = CompanionAccess.PairingKey(CompanionCaller.Chrome)!;

    private static CompanionAccessDecision D(CompanionCaller via, CompanionRequestType type, string[] connected, string[] allowed, string[] refused) =>
        CompanionAccess.Decide(new CompanionRequest("a", type, via), connected, allowed, refused);

    [Fact]
    public void TheFirstContactAsksTheUser() =>
        Assert.Equal(CompanionAccessDecision.NeedsPairing, D(CompanionCaller.Chrome, CompanionRequestType.Status, Chrome, [], []));

    [Fact]
    public void AnAllowedExtensionIsAnswered() =>
        Assert.Equal(CompanionAccessDecision.Allow, D(CompanionCaller.Chrome, CompanionRequestType.Receive, Chrome, [ChromeKey], []));

    [Fact]
    public void RefusedExtensionWinsOverAllowedWithoutAsking() =>
        Assert.Equal(CompanionAccessDecision.Refused, D(CompanionCaller.Chrome, CompanionRequestType.Status, Chrome, [ChromeKey], [ChromeKey]));

    [Fact]
    public void PairingDoesNotOpenAnUnconnectedBrowser() =>
        Assert.Equal(CompanionAccessDecision.NotConnected, D(CompanionCaller.Chrome, CompanionRequestType.Status, [], [ChromeKey], []));

    [Fact]
    public void ALinkNeedsNoPairing() =>
        Assert.Equal(CompanionAccessDecision.Allow, D(CompanionCaller.Link, CompanionRequestType.Pay, [], [], []));

    [Fact]
    public void EachBrowserIsPairedOnItsOwnAndNamesItsExtensionId()
    {
        string firefox = CompanionAccess.PairingKey(CompanionCaller.Firefox)!;
        Assert.NotEqual(ChromeKey, firefox);
        Assert.Contains("iaepljanlbkpnjlngdaahjpjpjdbebej", ChromeKey, StringComparison.Ordinal);
        Assert.Equal(CompanionAccessDecision.NeedsPairing, D(CompanionCaller.Firefox, CompanionRequestType.Status, ["chrome", "firefox"], [ChromeKey], []));
        Assert.Null(CompanionAccess.PairingKey(CompanionCaller.Link));
    }
}
