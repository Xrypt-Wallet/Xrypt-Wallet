using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

public sealed class BridgeRequestGateOriginTests
{
    private long _now = 1_000;

    private BridgeRequestGate Gate() => new(() => _now);

    [Fact]
    public void AnAllowanceIsForOneOriginNotOneHost()
    {
        BridgeRequestGate gate = Gate();
        object wallet = new();
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "https://shop.example"));
        Assert.True(gate.Allow());

        // The same host with another scheme and port is not the site the user approved.
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "http://shop.example:8443"));
        Assert.Equal("http://shop.example:8443", gate.AskedHost);

        // The approval for the first origin remains and is used once.
        Assert.True(gate.TryTake(wallet, CompanionCaller.Chrome, "https://shop.example"));
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "https://shop.example"));
    }

    [Fact]
    public void AllowAppliesToTheQuestionThatIsShowing()
    {
        BridgeRequestGate gate = Gate();
        object wallet = new();
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "https://a.example"));
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "https://b.example"));
        Assert.Equal("https://b.example", gate.AskedHost); // the origin the banner names
        Assert.True(gate.Allow());
        Assert.False(gate.TryTake(wallet, CompanionCaller.Chrome, "https://a.example")); // a.example was never approved
        Assert.True(gate.TryTake(wallet, CompanionCaller.Chrome, "https://b.example"));
    }
}
