using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the release's CI gate (S6-03): the five required jobs must have completed with success, while a
/// macOS job blocks the release only when it ran and failed. A macOS job no runner took ends cancelled, and the
/// release must not stop for it.</summary>
public sealed class S603CiGateTests
{
    private static string Release()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            string file = Path.Combine(dir, ".github", "workflows", "release.yml");
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return File.ReadAllText(file).Replace("\r\n", "\n", StringComparison.Ordinal);
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    /// <summary>Returns the awk condition of the loop over <paramref name="firstJob"/> and the jobs listed with it.</summary>
    private static string ConditionAfter(string release, string firstJob)
    {
        int loop = release.IndexOf("for job in \"" + firstJob + "\"", StringComparison.Ordinal);
        Assert.True(loop >= 0, "no loop over " + firstJob);
        Match awk = Regex.Match(release[loop..], @"awk -F'\\t' -v j=""\$job"" '([^']*)'");
        Assert.True(awk.Success, "no awk test after the loop over " + firstJob);
        return awk.Groups[1].Value;
    }

    [Fact]
    public void ACancelledMacJobDoesNotStopTheRelease()
    {
        string mac = ConditionAfter(Release(), "Build + unit tests (macos-15)");
        Assert.Contains("$2 == \"completed\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"success\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"skipped\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"cancelled\"", mac, StringComparison.Ordinal);
    }

    [Fact]
    public void TheRequiredJobsMustHaveSucceeded()
    {
        string release = Release();
        string required = ConditionAfter(release, "Build + unit tests (ubuntu-24.04)");
        Assert.Contains("$2 == \"completed\" && $3 == \"success\"", required, StringComparison.Ordinal);
        Assert.DoesNotContain("cancelled", required, StringComparison.Ordinal);
        foreach (string job in new[]
                 {
                     "Build + unit tests (windows-2025)", "Integration + end-to-end vs real monero-wallet-rpc (private regtest chain)",
                     "Browser link extension (unit tests + build)", "UI smoke test + screenshots",
                 })
        {
            Assert.Contains("\"" + job + "\"", release, StringComparison.Ordinal);
        }
    }
}
