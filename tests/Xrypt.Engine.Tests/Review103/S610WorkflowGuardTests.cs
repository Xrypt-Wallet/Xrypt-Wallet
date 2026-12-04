using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Guards properties of the workflows that substring checks did not hold (S6-10): every action pinned to a
/// commit, no trigger that runs with secrets on outside code, write access only where it is needed, locked restores.
/// Also the version rule for a pre-release (S6-11) and the release gates added in review 103.</summary>
public sealed class S610WorkflowGuardTests
{
    private static string Root()
    {
        for (string? dir = AppContext.BaseDirectory; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            if (File.Exists(Path.Combine(dir, "Xrypt.sln")))
            {
                return dir;
            }
        }

        throw new InvalidOperationException("The repository root (Xrypt.sln) was not found above the test folder.");
    }

    private static IEnumerable<(string Name, string Text)> Workflows() =>
        Directory.EnumerateFiles(Path.Combine(Root(), ".github", "workflows"), "*.yml")
            .Select(f => (Path.GetFileName(f), File.ReadAllText(f).Replace("\r\n", "\n", StringComparison.Ordinal)));

    [Fact]
    public void EveryActionIsPinnedToAFullCommit()
    {
        foreach ((string name, string text) in Workflows())
        {
            foreach (Match use in Regex.Matches(text, @"^\s*(?:-\s+)?uses:\s+(\S+)", RegexOptions.Multiline))
            {
                string target = use.Groups[1].Value;
                Assert.True(target.StartsWith("./", StringComparison.Ordinal) || Regex.IsMatch(target, @"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$"),
                    $"{name}: '{target}' is not pinned to a 40-character commit");
            }
        }
    }

    [Fact]
    public void NoWorkflowRunsOnTriggersThatHandOutsideCodeItsSecrets()
    {
        foreach ((string name, string text) in Workflows())
        {
            Assert.DoesNotMatch(@"(?m)^\s*(pull_request_target|workflow_run)\s*:", text);
            Assert.True(Regex.IsMatch(text, @"(?m)^permissions:\n  contents: read\n"), $"{name}: the default permission is not read-only");
        }
    }

    /// <summary>Returns the jobs of a workflow (two-space keys under jobs:) that grant the given permission.</summary>
    private static List<string> JobsGranting(string text, string permission)
    {
        var jobs = new List<string>();
        string? job = null;
        bool inJobs = false;
        foreach (string line in text.Split('\n'))
        {
            if (line == "jobs:")
            {
                inJobs = true;
                continue;
            }

            if (inJobs && Regex.Match(line, @"^  ([\w-]+):\s*$") is { Success: true } m)
            {
                job = m.Groups[1].Value;
            }
            else if (job is not null && Regex.IsMatch(line, @"^\s+" + Regex.Escape(permission) + @"\s*(#.*)?$"))
            {
                jobs.Add(job);
            }
        }

        return jobs;
    }

    [Fact]
    public void WriteAccessIsGrantedOnlyWhereItIsNeeded()
    {
        var granted = Workflows().SelectMany(w => JobsGranting(w.Text, "contents: write").Select(j => w.Name + ":" + j)).Order().ToList();
        Assert.Equal(["e2e-windows.yml:share-screenshots", "release.yml:e2e-windows", "release.yml:release"], granted);

        var identity = Workflows().SelectMany(w => JobsGranting(w.Text, "id-token: write").Select(j => w.Name + ":" + j)).ToList();
        Assert.Equal(["release.yml:release"], identity);
    }

    [Fact]
    public void TheReleaseRestoresLockedAndHoldsItsGates()
    {
        string release = File.ReadAllText(Path.Combine(Root(), ".github", "workflows", "release.yml"));
        Assert.Contains("dotnet restore Xrypt.sln --locked-mode", release, StringComparison.Ordinal);
        Assert.Contains("dotnet restore Xrypt.sln --locked-mode", File.ReadAllText(Path.Combine(Root(), "publish-linux.sh")), StringComparison.Ordinal);
        Assert.Contains("dotnet restore Xrypt.sln --locked-mode", File.ReadAllText(Path.Combine(Root(), "publish-windows.ps1")), StringComparison.Ordinal);
        Assert.Contains("tools/runtime-packs.sh locks", release, StringComparison.Ordinal);
        Assert.Contains("commits/$GITHUB_SHA/check-runs", release, StringComparison.Ordinal);       // CI passed (S6-03)
        Assert.Contains("refs/tags/$tag^{commit}", release, StringComparison.Ordinal);              // no tag elsewhere (S6-05)
        Assert.Single(Regex.Matches(release, "persist-credentials: false"));                        // the release job (S6-17)
        Assert.Equal(2, Regex.Matches(release, @"releases\?per_page=100").Count);                   // plan, and again with write access (S6-02)

        // The integration job runs the official CLI, not Ubuntu's older package (S6-06).
        string ci = File.ReadAllText(Path.Combine(Root(), ".github", "workflows", "ci.yml"));
        Assert.DoesNotContain("apt-get install -y --no-install-recommends monero", ci, StringComparison.Ordinal);
        Assert.Contains("81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92", ci, StringComparison.Ordinal);
        Assert.Contains("MinimumVersion", ci, StringComparison.Ordinal);
    }

    [Fact]
    public void APreReleaseVersionPassesTheVersionRule()
    {
        const string Project = "<ReleaseVersion>1.0.3-rc.1</ReleaseVersion><Version>1.0.3-rc.1</Version><FileVersion>1.0.3.0</FileVersion>";
        const string Manifest = "<assemblyIdentity version=\"1.0.3.0\" name=\"Xrypt.App\" />";
        ReleasePinsTests.AssertVersionWrittenEverywhere(Project, "<Version>1.0.3-rc.1</Version>", Manifest, "# Changelog\n\n## 1.0.3-rc.1\n");

        // The numeric forms carry the numeric part, never the suffix.
        Assert.ThrowsAny<Exception>(() => ReleasePinsTests.AssertVersionWrittenEverywhere(
            Project.Replace("<FileVersion>1.0.3.0", "<FileVersion>1.0.3-rc.1.0", StringComparison.Ordinal), "<Version>1.0.3-rc.1</Version>", Manifest, "\n## 1.0.3-rc.1\n"));
    }
}
