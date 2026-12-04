using System.Reflection;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Covers the official address in the file properties (S6-04) and the Windows manifest (S6-20).</summary>
public sealed class S604FileDetailsTests
{
    [Fact]
    public void TheDescriptionWindowsShowsAsCommentsCarriesTheOfficialAddress()
    {
        string? description = typeof(OfficialSource).Assembly.GetCustomAttribute<AssemblyDescriptionAttribute>()?.Description;
        Assert.NotNull(description);
        Assert.Contains(OfficialSource.RepositoryUrl, description, StringComparison.Ordinal);
    }

    [Fact]
    public void TheManifestAsksForNoElevationAndNamesWindows10()
    {
        string? dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "Xrypt.sln")))
        {
            dir = Path.GetDirectoryName(dir);
        }

        Assert.NotNull(dir);
        string manifest = File.ReadAllText(Path.Combine(dir, "src", "Xrypt.App", "app.manifest"));
        Assert.Contains("<requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\" />", manifest, StringComparison.Ordinal);
        Assert.Contains("<supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\" />", manifest, StringComparison.Ordinal);
    }
}
