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
        // draft-signature reads the draft's files, which only an account with push access sees (D15); it writes nothing.
        Assert.Equal(["e2e-windows.yml:share-screenshots", "release.yml:draft-signature", "release.yml:e2e-windows", "release.yml:release"], granted);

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
        Assert.Equal(2, Regex.Matches(release, "persist-credentials: false").Count);                // the release and draft-signature jobs (S6-17, D15)
        Assert.Equal(3, Regex.Matches(release, @"releases\?per_page=100").Count);                   // plan, again with write access (S6-02), the draft check (D15)
        Assert.Contains("needs.plan.outputs.check_draft == 'true'", release, StringComparison.Ordinal);    // a draft is checked before Publish (D15)
        Assert.Contains("bash tools/verify-release-signature.sh \"$dir\" \"$TAG\"", release, StringComparison.Ordinal);

        // I1: the draft check runs only from the default branch, at the commit the draft was built from, because it uses
        // that commit's release key and verify script; and a run from a tag names the same version as its tag.
        int checkStart = release.IndexOf("if [ \"${INPUT_CHECK_DRAFT:-false}\" = \"true\" ]; then", StringComparison.Ordinal);
        string checkBranch = release[checkStart..release.IndexOf("exit 0", checkStart, StringComparison.Ordinal)];
        Assert.Contains("git merge-base --is-ancestor \"$GITHUB_SHA\" \"origin/$DEFAULT_BRANCH\"", checkBranch, StringComparison.Ordinal);
        string draftJob = release[release.IndexOf("  draft-signature:", StringComparison.Ordinal)..release.IndexOf("  signature:", StringComparison.Ordinal)];
        Assert.Contains(".target_commitish", draftJob, StringComparison.Ordinal);
        Assert.Contains("if [ \"$target\" != \"$GITHUB_SHA\" ]; then", draftJob, StringComparison.Ordinal);
        Assert.True(draftJob.IndexOf("$target\" != \"$GITHUB_SHA", StringComparison.Ordinal) < draftJob.IndexOf("verify-release-signature.sh", StringComparison.Ordinal));
        Assert.DoesNotContain("ready to publish", draftJob, StringComparison.Ordinal); // it verifies the signature over SHA256SUMS only
        Assert.Contains("[ \"$INPUT_VERSION\" != \"$GITHUB_REF_NAME\" ]", release, StringComparison.Ordinal);

        // The integration job runs the official CLI, not Ubuntu's older package (S6-06).
        string ci = File.ReadAllText(Path.Combine(Root(), ".github", "workflows", "ci.yml"));
        Assert.DoesNotContain("apt-get install -y --no-install-recommends monero", ci, StringComparison.Ordinal);
        Assert.Contains("81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92", ci, StringComparison.Ordinal);
        Assert.Contains("MinimumVersion", ci, StringComparison.Ordinal);
    }

    /// <summary>Runs the check of release.yml over the CI runs of a commit. One commit has a run for its branch, for a pull
    /// request and for the default branch, and a pass in one of them does not outweigh a failure in another.</summary>
    [Fact]
    public void AReleaseNeedsEveryCiRunOfTheCommit()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // no awk there; the workflow runs it on Linux
        }

        string release = File.ReadAllText(Path.Combine(Root(), ".github", "workflows", "release.yml"));
        string rule = Regex.Match(release, @"if ! awk -F'\\t' -v j=""\$job"" '([^']+)' <<<""\$runs""").Groups[1].Value;
        Assert.NotEmpty(rule);

        Assert.True(Accepts("completed\tsuccess"));
        Assert.True(Accepts("completed\tsuccess", "completed\tsuccess"));
        Assert.True(Accepts("completed\tcancelled", "completed\tsuccess"));
        Assert.False(Accepts());
        Assert.False(Accepts("completed\tcancelled"));
        Assert.False(Accepts("completed\tskipped"));
        foreach (string bad in new[] { "completed\tfailure", "completed\ttimed_out", "completed\tstartup_failure", "in_progress\t", "queued\t" })
        {
            Assert.False(Accepts(bad));
            Assert.False(Accepts(bad, "completed\tsuccess"));
            Assert.False(Accepts("completed\tsuccess", bad));
        }

        bool Accepts(params string[] rows)
        {
            var psi = new System.Diagnostics.ProcessStartInfo("awk") { RedirectStandardInput = true, UseShellExecute = false };
            foreach (string arg in new[] { "-F\\t", "-v", "j=the job", rule })
            {
                psi.ArgumentList.Add(arg);
            }

            using System.Diagnostics.Process awk = System.Diagnostics.Process.Start(psi)!;
            awk.StandardInput.Write("another job\tcompleted\tfailure\n" + string.Concat(rows.Select(r => "the job\t" + r + "\n")));
            awk.StandardInput.Close();
            Assert.True(awk.WaitForExit(30_000));
            return awk.ExitCode == 0;
        }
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
