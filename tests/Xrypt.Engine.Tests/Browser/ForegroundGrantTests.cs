using Xrypt.Engine.Browser;
using Xunit;

namespace Xrypt.Engine.Tests.Browser;

/// <summary>Covers the native host granting the foreground only to a server running its own program file.</summary>
public sealed class ForegroundGrantTests
{
    [Fact]
    public void TheSameFileIsTheSameProgram()
    {
        string path = Path.Combine(Path.GetTempPath(), "xrt-app", "Xrypt.exe");
        Assert.True(CompanionClient.SamePath(path, path));
        Assert.True(CompanionClient.SamePath(path, Path.Combine(Path.GetTempPath(), "xrt-app", "..", "xrt-app", "Xrypt.exe")));
    }

    [Fact]
    public void AnotherFileOrAnUnknownOneIsNot()
    {
        string path = Path.Combine(Path.GetTempPath(), "xrt-app", "Xrypt.exe");
        Assert.False(CompanionClient.SamePath(path, Path.Combine(Path.GetTempPath(), "xrt-other", "Xrypt.exe")));
        Assert.False(CompanionClient.SamePath(path, null));
        Assert.False(CompanionClient.SamePath(null, path));
        Assert.False(CompanionClient.SamePath(path, " "));
    }

    [Fact]
    public void CaseCountsOnlyWhereTheSystemIgnoresIt()
    {
        string path = Path.Combine(Path.GetTempPath(), "xrt-app", "Xrypt.exe");
        Assert.Equal(OperatingSystem.IsWindows(), CompanionClient.SamePath(path, path.ToUpperInvariant()));
    }
}
