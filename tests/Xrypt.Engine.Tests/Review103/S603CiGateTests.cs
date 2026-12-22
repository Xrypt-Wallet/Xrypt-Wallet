using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards the release's CI gate (S6-03): the five required jobs must have completed with success, while a
/// macOS job blocks the release only when it ran and failed. A macOS job no runner took ends cancelled, and the
/// release must not stop for it.</summary>
public sealed class S603CiGateTests
{
    private static string Release() => Workflow("release.yml");

    private static string Workflow(string name)
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            string file = Path.Combine(dir, ".github", "workflows", name);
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
        string mac = ConditionAfter(Release(), "Build + unit tests (macos-15-intel)");
        Assert.Contains("$2 == \"completed\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"success\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"skipped\"", mac, StringComparison.Ordinal);
        Assert.Contains("$3 != \"cancelled\"", mac, StringComparison.Ordinal);
    }

    /// <summary>The gate finds CI's jobs by name, and the build job's name comes from the runner image in ci.yml's matrix.
    /// A new macOS image there would drop the macOS jobs out of the gate without a sound, so the gate must name the
    /// macOS jobs that CI runs.</summary>
    [Fact]
    public void TheGateNamesTheMacJobsCiRuns()
    {
        string ci = Workflow("ci.yml");
        string release = Release();
        Match matrix = Regex.Match(ci, @"\n\s*os: \[([^\]]*)\]");
        Assert.True(matrix.Success, "no os matrix in ci.yml");
        string[] macs = Array.FindAll(
            Array.ConvertAll(matrix.Groups[1].Value.Split(','), s => s.Trim()),
            s => s.StartsWith("macos", StringComparison.Ordinal));
        string mac = Assert.Single(macs);
        _ = ConditionAfter(release, $"Build + unit tests ({mac})"); // the macOS loop starts with this job

        const string integration = "Integration vs real monero-wallet-rpc on macOS (private regtest chain)";
        Assert.Contains("name: " + integration, ci, StringComparison.Ordinal);
        Assert.Contains("\"" + integration + "\"", release, StringComparison.Ordinal);
    }

    [Fact]
    public void TheRequiredJobsMustHaveSucceeded()
    {
        string release = Release();
        string required = ConditionAfter(release, "Build + unit tests (ubuntu-24.04)");
        Assert.Contains("$2 == \"completed\" && $3 == \"success\"", required, StringComparison.Ordinal);
        Assert.Contains("exit !(ok && !bad)", required, StringComparison.Ordinal); // a run that was cancelled or skipped passes only beside one that succeeded
        Assert.Contains("ok = 1; else if ($2 != \"completed\" ||", required, StringComparison.Ordinal);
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
