using Xunit;

namespace Xrypt.App.Tests;

/// <summary>What Enhanced Security says on Linux: every part that failed at start, and what the session cannot
/// keep from other programs.</summary>
public sealed class LinuxEnhancedSecurityTests
{
    [Fact]
    public void EachPartThatFailedIsNamedAndNothingElse()
    {
        Assert.Empty(LinuxEnhancedSecurity.Missing(closed: true, traced: false, portClosed: true, backendOpen: false, relayFailed: false));
        Assert.Contains("memory of Xrypt", Assert.Single(LinuxEnhancedSecurity.Missing(false, false, true, false, false)), StringComparison.Ordinal);
        Assert.Contains("debugger", Assert.Single(LinuxEnhancedSecurity.Missing(true, true, true, false, false)), StringComparison.Ordinal);
        Assert.Contains("diagnostics port", Assert.Single(LinuxEnhancedSecurity.Missing(true, false, false, false, false)), StringComparison.Ordinal);
        Assert.Contains("wallet backend", Assert.Single(LinuxEnhancedSecurity.Missing(true, false, true, true, false)), StringComparison.Ordinal);
        Assert.Contains("Browser link", Assert.Single(LinuxEnhancedSecurity.Missing(true, false, true, false, true)), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("x11", null, false)]
    [InlineData(null, null, false)]
    [InlineData("wayland", null, true)]
    [InlineData(null, "wayland-0", true)]
    public void TheNoteNamesTheKindOfSession(string? type, string? display, bool wayland)
    {
        string note = LinuxEnhancedSecurity.DisplayNote(type, display);
        Assert.StartsWith(wayland ? "This session uses Wayland" : "This session uses X11", note, StringComparison.Ordinal);
        Assert.Contains("Enhanced Security cannot stop that.", note, StringComparison.Ordinal);
    }
}
