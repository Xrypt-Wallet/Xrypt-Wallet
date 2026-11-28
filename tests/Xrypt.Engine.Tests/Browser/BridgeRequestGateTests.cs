using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the rule that a browser receives a new address only after the user approves it in the app.</summary>
public sealed class BridgeRequestGateTests
{
    private long _now = 1_000;
    private readonly object _wallet = new();

    private BridgeRequestGate Gate() => new(() => _now);

    [Fact]
    public void TheFirstRequestOnlyAsks()
    {
        var gate = Gate();
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
        Assert.Equal("shop.example", gate.AskedHost);
    }

    [Fact]
    public void AfterTheUserAllowsItTheNextRequestGetsOneAddress()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        Assert.True(gate.Allow());
        Assert.Null(gate.AskedHost);
        Assert.True(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example")); // the approval is used up, so the request asks again
    }

    [Fact]
    public void AnAllowanceIsForThatSiteAndThatWalletOnly()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        gate.Allow();
        Assert.False(gate.TryTake(new object(), CompanionCaller.Chrome, "shop.example"));
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "other.example"));
    }

    [Fact]
    public void AnAllowanceIsForTheBrowserThatAsked()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        Assert.Equal(CompanionCaller.Chrome, gate.AskedCaller);
        Assert.True(gate.Allow());

        // A Firefox request for the same site does not use the Chrome approval and asks again.
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Firefox, "shop.example"));
        Assert.Equal(CompanionCaller.Firefox, gate.AskedCaller);
        Assert.True(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
    }

    [Fact]
    public void ForgetDropsOnlyThatBrowsersQuestionAndApproval()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        gate.Allow();
        gate.TryTake(_wallet, CompanionCaller.Firefox, "other.example");
        gate.Forget(CompanionCaller.Chrome);
        Assert.Equal(CompanionCaller.Firefox, gate.AskedCaller); // the Firefox question still waits

        gate.Forget(CompanionCaller.Firefox);
        Assert.Null(gate.AskedCaller);
        Assert.Null(gate.AskedHost);
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example")); // the Chrome approval was dropped too
    }

    [Fact]
    public void NothingWaitsForever()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        _now += (long)BridgeRequestGate.Lifetime.TotalMilliseconds + 1;
        Assert.Null(gate.AskedHost);
        Assert.False(gate.Allow());

        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        gate.Allow();
        _now += (long)BridgeRequestGate.Lifetime.TotalMilliseconds + 1;
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
    }

    [Fact]
    public void AllowWithoutAQuestionAllowsNothing()
    {
        var gate = Gate();
        Assert.False(gate.Allow());
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
    }

    [Fact]
    public void ClearDropsTheQuestionAndTheAllowance()
    {
        var gate = Gate();
        gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example");
        gate.Allow();
        gate.Clear();
        Assert.False(gate.TryTake(_wallet, CompanionCaller.Chrome, "shop.example"));
    }

    [Theory]
    [InlineData("e2e shop", "https://shop.example/checkout", false, "")]
    [InlineData("", "https://shop.example/checkout", false, "")]
    [InlineData("e2e shop", "https://shop.example/checkout", true, "e2e shop")]
    [InlineData("", "https://shop.example/checkout", true, "shop.example")]
    [InlineData("", "", true, "no page")]
    public void SiteNamesReachTheVaultOnlyWhenTheUserTurnedThatOn(string label, string origin, bool save, string expected) =>
        Assert.Equal(expected, BridgeRequestGate.LabelFor(label, origin, save));
}
