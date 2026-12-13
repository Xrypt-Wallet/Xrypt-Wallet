using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks the words the wallet screen gives for how the connection to a node is protected: each state follows from
/// the address and the trust rules (a pin wins over a skip, a skip over a read this session), and a state that nothing has
/// decided yet is never reported as protected.</summary>
public class NodeProtectionTests
{
    private const string Pin = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa7777bbbb8888";

    [Theory]
    [InlineData("https://node.example.org:18081", true, false, false, NodeProtection.HttpsPinned)]
    [InlineData("https://node.example.org:18081", false, false, true, NodeProtection.HttpsReadThisSession)]
    [InlineData("https://node.example.org:18081", false, true, false, NodeProtection.HttpsNotChecked)]
    [InlineData("http://node.example.org:18081", false, false, false, NodeProtection.HttpPlain)]
    [InlineData("http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18081", false, false, false, NodeProtection.Onion)]
    [InlineData("http://127.0.0.1:18081", false, false, false, NodeProtection.Local)]
    [InlineData("http://localhost:38081/", false, false, false, NodeProtection.Local)]
    [InlineData("https://127.0.0.1:18081", false, false, false, NodeProtection.Local)]
    public void EachStateHasItsName(string address, bool pinned, bool skipped, bool read, NodeProtection expected) =>
        Assert.Equal(expected, NodeProtections.Of(address, pinned ? Pin : null, skipped, read));

    [Fact]
    public void ThePinWinsOverASkipAndASkipOverARead()
    {
        const string Node = "https://node.example.org:18081";
        Assert.Equal(NodeProtection.HttpsPinned, NodeProtections.Of(Node, Pin, skipped: true, readThisSession: true));
        Assert.Equal(NodeProtection.HttpsNotChecked, NodeProtections.Of(Node, null, skipped: true, readThisSession: true));
        Assert.Equal(NodeProtection.HttpsReadThisSession, NodeProtections.Of(Node, null, skipped: false, readThisSession: true));
    }

    [Fact]
    public void AnHttpsNodeNothingHasDecidedIsNeverProtected()
    {
        Assert.Equal(NodeProtection.None, NodeProtections.Of("https://node.example.org:18081", null, false, false));
        Assert.Equal(NodeProtection.None, NodeProtections.Of("https://node.example.org:18081/", null, false, false));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("node.example.org:18081")]
    [InlineData("ftp://node.example.org:21")]
    [InlineData("http://node.example.org")] // no port: not an address the wallet accepts
    public void WhatIsNotANodeAddressSaysNothing(string? address) =>
        Assert.Equal(NodeProtection.None, NodeProtections.Of(address, Pin, true, true));

    [Fact]
    public void AnOnionOrI2pAddressIsAuthenticatedByItselfWhateverTheScheme()
    {
        Assert.Equal(NodeProtection.Onion, NodeProtections.Of("https://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:18081", null, false, false));
        Assert.Equal(NodeProtection.Onion, NodeProtections.Of("http://ABCDEFGH.ONION:18081", Pin, true, false));
        Assert.Equal(NodeProtection.I2p, NodeProtections.Of("http://abcdefgh.b32.i2p:18081", null, false, false));
    }

    [Fact]
    public void ALookalikeOfALocalNameIsPlainHttp()
    {
        Assert.Equal(NodeProtection.HttpPlain, NodeProtections.Of("http://localhost.example.org:18081", null, false, false));
        Assert.Equal(NodeProtection.HttpPlain, NodeProtections.Of("http://127.0.0.1.example.org:18081", null, false, false));
        Assert.Equal(NodeProtection.HttpPlain, NodeProtections.Of("http://192.168.1.20:18081", null, false, false));
    }

    [Theory]
    [InlineData("http://node.example.org:18081", true)]
    [InlineData("http://192.168.1.20:18081", true)]
    [InlineData("http://127.0.0.1:18081", false)]
    [InlineData("https://node.example.org:18081", false)]
    [InlineData("http://abcdefgh.onion:18081", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void OnlyPlainHttpOnAnotherComputerGetsTheNote(string? address, bool expected) =>
        Assert.Equal(expected, NodeProtections.IsPlainHttp(address));
}
