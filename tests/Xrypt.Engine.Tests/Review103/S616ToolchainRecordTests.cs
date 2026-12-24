using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the toolchain record in the release notes (S6-16): the Inno Setup that runs is the real ISCC.exe from
/// its install folder, never the Chocolatey shim on PATH; its version is the one the compiler names while it builds the
/// setup program, since its files read 0.0.0.0; and the build throws unless the SDK, Inno Setup and WiX each report a
/// plain dotted version that is not all zeros.</summary>
public sealed class S616ToolchainRecordTests
{
    private const string PlainVersion = @"'^\d+(\.\d+){1,3}$'";
    private const string AllZeros = "'^[0.]+$'";

    private static string Script() => File.ReadAllText(Path.Combine(ReleaseKeyTests.Root(), "tools", "build-installers.ps1"));

    private static string Release() => File.ReadAllText(Path.Combine(ReleaseKeyTests.Root(), ".github", "workflows", "release.yml"));

    [Fact]
    public void TheRealIsccRunsNotTheShim()
    {
        string script = Script();
        Assert.DoesNotContain("Get-Command iscc", script, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"$dir = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6'", script, StringComparison.Ordinal);
        Assert.Contains("$said = & (Join-Path $innoDir 'ISCC.exe') ", script, StringComparison.Ordinal);
    }

    [Fact]
    public void TheInnoVersionIsTheOneTheCompilerNamesWhileItRuns()
    {
        string script = Script();
        Assert.Contains("$said | Select-String '^Compiler engine version: Inno Setup (.+)$'", script, StringComparison.Ordinal);
        Assert.DoesNotContain("'ISCC.exe')).VersionInfo", script, StringComparison.Ordinal);
        Assert.DoesNotContain("'ISCC.exe') /Q", script, StringComparison.Ordinal); // quiet, it does not say its version
    }

    [Fact]
    public void EveryRecordedVersionMustBePlainAndNotAllZeros()
    {
        string script = Script();
        Assert.Contains($"function Test-PlainVersion([string] $v) {{ $v -match {PlainVersion} -and $v -notmatch {AllZeros} }}", script, StringComparison.Ordinal);
        Assert.Contains("if (-not (Test-PlainVersion $innoVersion)) { throw", script, StringComparison.Ordinal);
        Assert.Contains("if (-not (Test-PlainVersion $wixVersion)) { throw", script, StringComparison.Ordinal);
        Assert.Contains("- Inno Setup $innoVersion (pinned: $InnoPin)", script, StringComparison.Ordinal);
        Assert.Contains("- WiX Toolset $wixVersion (pinned: $WixPin)", script, StringComparison.Ordinal);
        Assert.Contains("$InnoPin = '6.7.1'", script, StringComparison.Ordinal);
        Assert.Contains("$WixPin = '3.14.1'", script, StringComparison.Ordinal);

        string release = Release();
        Assert.Contains($"if ($sdk -notmatch {PlainVersion}) {{ throw", release, StringComparison.Ordinal);
        Assert.Contains("\"- .NET SDK $sdk\"", release, StringComparison.Ordinal);
        Assert.Contains("-Toolchain \"$env:RUNNER_TEMP/tools.md\"", release, StringComparison.Ordinal);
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
        // The same patterns as the script; .NET and PowerShell read them alike for these strings.
        bool accepted = Regex.IsMatch(version, PlainVersion.Trim('\'')) && !Regex.IsMatch(version, AllZeros.Trim('\''));
        Assert.Equal(plain, accepted);
    }
}
