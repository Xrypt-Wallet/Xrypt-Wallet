using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the toolchain record in the release notes (S6-16): the Inno Setup that runs is the real ISCC.exe from
/// its install folder, never the Chocolatey shim on PATH; its version comes from Inno Setup's uninstall record
/// ("Inno Setup 6_is1"), whose install folder must be the folder of that ISCC.exe, since ISCC.exe's own version
/// resource reads 0.0.0.0; and the step throws unless the SDK, Inno Setup and WiX each report a plain dotted version
/// that is not all zeros.</summary>
public sealed class S616ToolchainRecordTests
{
    private const string PlainVersion = @"'^\d+(\.\d+){1,3}$'";
    private const string AllZeros = "'^[0.]+$'";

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
    public void TheInnoVersionComesFromItsUninstallRecordForTheSameFolder()
    {
        string release = Release();
        Assert.Contains(@"\Microsoft\Windows\CurrentVersion\Uninstall\Inno Setup 6_is1", release, StringComparison.Ordinal);
        Assert.Contains("$inno = \"$($record.DisplayVersion)\".Trim()", release, StringComparison.Ordinal);
        Assert.DoesNotContain("$inno = \"$((Get-Item $iscc).VersionInfo", release, StringComparison.Ordinal);
        Assert.Contains("if (-not $record) { throw", release, StringComparison.Ordinal);
        Assert.Contains("[IO.Path]::GetFullPath($innoDir) -ne [IO.Path]::GetFullPath((Split-Path $iscc))", release, StringComparison.Ordinal);

        // Every candidate is printed, so the run's log shows where a version could come from.
        Assert.Contains("ISCC.exe ProductVersion: '$($file.ProductVersion)', FileVersion: '$($file.FileVersion)'", release, StringComparison.Ordinal);
        Assert.Contains("DisplayVersion: '$($record.DisplayVersion)', InstallLocation: '$($record.InstallLocation)'", release, StringComparison.Ordinal);
    }

    [Fact]
    public void EveryRecordedVersionMustBePlainAndNotAllZeros()
    {
        string release = Release();
        Assert.Contains($"function Test-PlainVersion([string] $v) {{ $v -match {PlainVersion} -and $v -notmatch {AllZeros} }}", release, StringComparison.Ordinal);
        Assert.Contains("if (-not (Test-PlainVersion $inno)) { throw", release, StringComparison.Ordinal);
        Assert.Contains("if (-not (Test-PlainVersion $sdk)) { throw", release, StringComparison.Ordinal);
        Assert.Contains($"if ($wixVersion -notmatch {PlainVersion} -or $wixVersion -match {AllZeros}) {{ throw", release, StringComparison.Ordinal);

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
    [InlineData("0.0.0.0", false)]
    [InlineData("0.0", false)]
    public void ThePlainVersionRuleAcceptsOnlyDottedNumbersThatAreNotAllZeros(string version, bool plain)
    {
        // The same patterns as the workflow; .NET and PowerShell read them alike for these strings.
        bool accepted = Regex.IsMatch(version, PlainVersion.Trim('\'')) && !Regex.IsMatch(version, AllZeros.Trim('\''));
        Assert.Equal(plain, accepted);
    }
}
