using Xrypt.Engine.Rpc;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>
/// Covers DaemonAddress, the one definition of a valid node URL that the create screen, the vault node update and the
/// process launcher all apply.
/// </summary>
public class DaemonAddressTests
{
    [Theory]
    [InlineData("http://127.0.0.1:18081")]
    [InlineData("https://node.example.org:38089")]
    [InlineData("  http://spaced.example:28081  ")] // surrounding whitespace is accepted
    public void IsValidAcceptsAbsoluteHttpUrls(string address)
    {
        Assert.True(DaemonAddress.IsValid(address));
        Assert.True(DaemonAddress.TryParse(address, out var uri));
        Assert.NotNull(uri);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-url")]
    [InlineData("node.example:18081")]      // no scheme
    [InlineData("ftp://node.example:18081")] // wrong scheme
    [InlineData("file:///etc/passwd")]
    public void IsValidRejectsOtherInput(string? address)
    {
        Assert.False(DaemonAddress.IsValid(address));
        Assert.False(DaemonAddress.TryParse(address, out _));
    }
}
