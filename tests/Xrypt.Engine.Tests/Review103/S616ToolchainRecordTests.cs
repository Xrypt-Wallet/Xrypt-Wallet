using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the toolchain record in the release notes (S6-16): the Inno Setup that runs is the real ISCC.exe from
/// its install folder, never the Chocolatey shim on PATH, and the step throws unless the SDK, Inno Setup and WiX each
/// report a plain dotted version.</summary>
public sealed class S616ToolchainRecordTests
{
    private const string PlainVersion = @"'^\d+(\.\d+){1,3}$'";

    private static string Release()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return File.ReadAllText(Path.Combine(dir, ".github", "workflows", "release.yml")).Replace("\r\n", "\n", StringComparison.Ordinal);
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    [Fact]
    public void TheRealIsccRunsNotTheShim()
    {
        string release = Release();
        Assert.DoesNotContain("Get-Command iscc.exe", release, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"$iscc = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'", release, StringComparison.Ordinal);
        Assert.Contains("& $iscc /Q", release, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryRecordedVersionMustBePlain()
    {
        string release = Release();
        foreach (string variable in new[] { "$inno", "$sdk", "$wixVersion" })
        {
            Assert.Contains($"if ({variable} -notmatch {PlainVersion}) {{ throw", release, StringComparison.Ordinal);
        }

        Assert.Contains("\"- Inno Setup $inno (pinned: 6.7.1)\"", release, StringComparison.Ordinal);
        Assert.Contains("\"- .NET SDK $sdk\"", release, StringComparison.Ordinal);
        Assert.Contains("\"- WiX Toolset $wixVersion (pinned: 3.14.1)\"", release, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("6.7.1", true)]
    [InlineData("6.7.1.0", true)]
    [InlineData("3.14.1.8722", true)]
    [InlineData("10.0.404", true)]
    [InlineData("0.0.0.0 - Chocolatey Shim: 1.0.0", false)]
    [InlineData("", false)]
    [InlineData("6.7.1 beta", false)]
    public void ThePlainVersionPatternAcceptsOnlyDottedNumbers(string version, bool plain)
    {
        // The same pattern as the workflow; .NET and PowerShell read it alike for these strings.
        Assert.Equal(plain, Regex.IsMatch(version, PlainVersion.Trim('\'')));
    }
}
