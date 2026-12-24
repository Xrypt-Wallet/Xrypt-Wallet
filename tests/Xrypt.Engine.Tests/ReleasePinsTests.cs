using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks, from the repository files, that the release inputs stay pinned: one SDK, the runtime pack hashes, a
/// release built from the default branch with attestation, and tarballs that name no runner account.</summary>
public class ReleasePinsTests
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

    private static string Read(params string[] parts) => File.ReadAllText(Path.Combine(new[] { Root() }.Concat(parts).ToArray()));

    [Fact]
    public void TheSdkIsOneExactVersionWithNoRollForward()
    {
        using JsonDocument json = JsonDocument.Parse(Read("global.json"));
        JsonElement sdk = json.RootElement.GetProperty("sdk");
        Assert.Matches(@"^\d+\.\d+\.\d+$", sdk.GetProperty("version").GetString()!);
        // Exactly that SDK, since a newer patch would bring runtime packs other than the pinned ones.
        Assert.Equal("disable", sdk.GetProperty("rollForward").GetString());
    }

    [Fact]
    public void EveryWorkflowTakesItsSdkFromGlobalJson()
    {
        foreach (string file in Directory.EnumerateFiles(Path.Combine(Root(), ".github", "workflows"), "*.yml"))
        {
            string text = File.ReadAllText(file);
            Assert.DoesNotContain("dotnet-version:", text, StringComparison.Ordinal);
            Assert.Equal(Regex.Matches(text, "actions/setup-dotnet@").Count, Regex.Matches(text, "global-json-file: global.json").Count);
        }
    }

    [Fact]
    public void TheRuntimePackPinsCoverEveryReleasePlatformWithRealHashes()
    {
        string[] lines = Read("tools", "runtime-packs.sha512").Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => !l.StartsWith('#')).ToArray();
        foreach (string rid in new[] { "win-x64", "linux-x64", "osx-x64", "osx-arm64" })
        {
            Assert.Contains(lines, l => l.StartsWith($"microsoft.netcore.app.runtime.{rid} ", StringComparison.Ordinal));

            // Every app host as well. The SDK carries only the host for its own system, so a release job on another
            // system downloads the rest, and an unpinned pack stops the release.
            Assert.Contains(lines, l => l.StartsWith($"microsoft.netcore.app.host.{rid} ", StringComparison.Ordinal));
        }

        foreach (string line in lines)
        {
            string[] parts = line.Trim().Split(' ');
            Assert.Equal(3, parts.Length);
            Assert.Equal(64, Convert.FromBase64String(parts[2]).Length); // SHA-512
        }

        Assert.Single(lines.Select(l => l.Split(' ')[1]).Distinct()); // a single runtime version from the single SDK
    }

    [Fact]
    public void TheReleaseChecksPacksAttestsAndStripsRunnerOwners()
    {
        string release = Read(".github", "workflows", "release.yml");
        Assert.Contains("actions/attest-build-provenance@", release, StringComparison.Ordinal);
        Assert.Contains("merge-base --is-ancestor", release, StringComparison.Ordinal);
        // No runner account in a tarball: the shared script packs the Linux and the macOS one.
        Assert.Contains("--owner=0 --group=0 --numeric-owner", Read("tools", "pack-release.sh"), StringComparison.Ordinal);
        // The installer tools a runner does not have are installed at a pinned version, checked by Chocolatey.
        string installers = Read("tools", "build-installers.ps1");
        Assert.Equal(2, Regex.Matches(installers, "^    choco install ", RegexOptions.Multiline).Count);
        Assert.Contains("choco install innosetup --version $InnoPin -y --no-progress --require-checksums", installers, StringComparison.Ordinal);
        Assert.Contains("choco install wixtoolset --version $WixPin -y --no-progress --require-checksums", installers, StringComparison.Ordinal);
        Assert.DoesNotContain("choco install", release, StringComparison.Ordinal);

        // CI checks the packs on every push through the two publish scripts, which run the same check after a real
        // publish, and it fails when a script leaves the lock files changed.
        string ci = Read(".github", "workflows", "ci.yml");
        Assert.Contains("./publish-linux.sh", ci, StringComparison.Ordinal);
        Assert.Contains("/tools/publish-release.sh\" linux-x64", Read("publish-linux.sh"), StringComparison.Ordinal);
        Assert.Contains("./publish-windows.ps1", ci, StringComparison.Ordinal);
        Assert.Contains("git diff --exit-code -- '*packages.lock.json'", ci, StringComparison.Ordinal);
        string publish = Read("tools", "publish-release.sh"); // every archive of a release goes through it as well
        Assert.Contains("\nbash tools/runtime-packs.sh check\n", publish, StringComparison.Ordinal);
        Assert.Contains("\nbash tools/runtime-packs.sh locks \"$backup\"\n", publish, StringComparison.Ordinal);
        Assert.Contains("& $bash tools/runtime-packs.sh check", Read("publish-windows.ps1"), StringComparison.Ordinal);
    }

    [Fact]
    public void ThePublishScriptsPutTheLockFilesBack()
    {
        // The publish restore writes entries that the lock files cannot describe. The scripts restore both files
        // whether the publish succeeded or not (a trap on exit, a finally block).
        string linux = Read("tools", "publish-release.sh");
        Assert.Contains("trap put_back_locks EXIT", linux, StringComparison.Ordinal);
        Assert.Contains("src/Xrypt.App/packages.lock.json src/Xrypt.Engine/packages.lock.json", linux, StringComparison.Ordinal);
        string windows = Read("publish-windows.ps1");
        Assert.Contains("finally {", windows, StringComparison.Ordinal);
        Assert.Contains("\"src\\Xrypt.App\\packages.lock.json\", \"src\\Xrypt.Engine\\packages.lock.json\"", windows, StringComparison.Ordinal);
    }

    [Fact]
    public void ThePackCheckHashesEachPackageItself()
    {
        string script = Read("tools", "runtime-packs.sh");
        Assert.Contains("openssl dgst -sha512 -binary", script, StringComparison.Ordinal);
        Assert.Contains("hash=$(sha512_base64 \"$nupkg\")", script, StringComparison.Ordinal);
        Assert.DoesNotContain("hash=$(tr -d", script, StringComparison.Ordinal); // the sidecar is compared and never trusted
        // without openssl every hash would be empty and look like a sidecar mismatch, so the script stops first with a reason
        int needs = script.IndexOf("command -v openssl", StringComparison.Ordinal);
        Assert.True(needs > 0 && needs < script.IndexOf("sha512_base64()", StringComparison.Ordinal));
    }

    [Fact]
    public void TheVersionIsTheSameEverywhereItIsWritten()
    {
        // A release writes its version by hand in four files, so one left behind fails here.
        AssertVersionWrittenEverywhere(Read("src", "Xrypt.App", "Xrypt.App.csproj"), Read("Directory.Build.props"),
            Read("src", "Xrypt.App", "app.manifest"), Read("CHANGELOG.md"));
    }

    /// <summary>Asserts the version rule on the given file texts. A pre-release (1.0.3-rc.1) is allowed, as the release
    /// workflow and RELEASE.md allow it; the numeric forms (FileVersion, the manifest) carry its numeric part.</summary>
    internal static void AssertVersionWrittenEverywhere(string project, string props, string manifest, string changelog)
    {
        string release = Regex.Match(project, "<ReleaseVersion>([^<]*)</ReleaseVersion>").Groups[1].Value;
        Assert.Matches(@"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$", release);
        string numeric = release.Split('-')[0];
        Assert.Contains($"<Version>{release}</Version>", project, StringComparison.Ordinal);
        Assert.Contains($"<FileVersion>{numeric}.0</FileVersion>", project, StringComparison.Ordinal);
        Assert.Contains($"<Version>{release}</Version>", props, StringComparison.Ordinal);
        Assert.Contains($"<assemblyIdentity version=\"{numeric}.0\" name=\"Xrypt.App\" />", manifest, StringComparison.Ordinal);
        Assert.Contains($"\n## {release}\n", changelog.Replace("\r\n", "\n", StringComparison.Ordinal), StringComparison.Ordinal);
    }

    /// <summary>The first release that keeps a self-review record (docs/RELEASE-CHECKLIST.md). 1.0.9 and earlier shipped
    /// without one, and none is written after the fact.</summary>
    private static readonly Version FirstReviewedRelease = new(1, 0, 10);

    private static readonly string[] ReviewSections =
    [
        "Commit reviewed", "Reviewed by", "Vault format", "Keys", "Network", "Installers", "Release workflow",
        "Dependencies", "Not tested", "Gate result", "CI result",
    ];

    [Fact]
    public void TheVersionBeingBuiltHasAFilledSelfReviewRecord()
    {
        string version = Regex.Match(Read("Directory.Build.props"), "<Version>([^<]*)</Version>").Groups[1].Value;
        string file = Path.Combine(Root(), "docs", "reviews", version + ".md");

        List<string> problems = ReviewRecordProblems(version, File.Exists(file) ? File.ReadAllText(file) : null);

        Assert.True(problems.Count == 0,
            $"docs/reviews/{version}.md is not a filled self-review record:\n  {string.Join("\n  ", problems)}\n"
            + $"From {FirstReviewedRelease} on, each version needs a record of what was reviewed before its tests pass. "
            + "Copy the template in docs/RELEASE-CHECKLIST.md, fill every section (\"No change\" is an answer) and remove "
            + "every TO FILL. This is part of raising the version in Directory.Build.props for a release; a change that "
            + "keeps the version does not need it.");
    }

    /// <summary>Returns what is wrong with the record of <paramref name="version"/>, nothing when it is filled or when the
    /// version is older than the first that keeps one. <paramref name="record"/> is null when there is no file.</summary>
    private static List<string> ReviewRecordProblems(string version, string? record)
    {
        if (Version.Parse(version.Split('-')[0]) < FirstReviewedRelease)
        {
            return [];
        }

        if (record is null)
        {
            return ["the file is missing"];
        }

        // Comments are the template's guidance, never an answer.
        string text = Regex.Replace(record.Replace("\r\n", "\n", StringComparison.Ordinal), "<!--.*?-->", "", RegexOptions.Singleline);
        var problems = new List<string>();
        if (!Regex.IsMatch(text, $@"^# Self-review record: {Regex.Escape(version)}[ \t]*$", RegexOptions.Multiline))
        {
            problems.Add($"its title is not '# Self-review record: {version}'");
        }

        foreach (string section in ReviewSections)
        {
            Match found = Regex.Match(text, $@"^## {Regex.Escape(section)}[ \t]*\n(.*?)(?=^## |\z)",
                RegexOptions.Multiline | RegexOptions.Singleline);
            if (!found.Success)
            {
                problems.Add($"'{section}' is missing");
            }
            else if (string.IsNullOrWhiteSpace(found.Groups[1].Value))
            {
                problems.Add($"'{section}' is empty");
            }
            else if (found.Groups[1].Value.Contains("TO FILL", StringComparison.OrdinalIgnoreCase))
            {
                problems.Add($"'{section}' still says TO FILL");
            }
        }

        return problems;
    }

    private static string FilledRecord(string version) =>
        $"# Self-review record: {version}\n\n" + string.Concat(ReviewSections.Select(s => $"## {s}\nNo change.\n<!-- guidance -->\n\n"));

    [Fact]
    public void TheReviewRuleStartsAtTheFirstReviewedRelease()
    {
        Assert.Empty(ReviewRecordProblems("1.0.9", null));
        Assert.Empty(ReviewRecordProblems("0.9.0", null));
        Assert.Single(ReviewRecordProblems("1.0.10", null));
        Assert.Single(ReviewRecordProblems("1.0.10-rc.1", null));
        Assert.Single(ReviewRecordProblems("1.1.0", null));
        Assert.Empty(ReviewRecordProblems("1.0.10", FilledRecord("1.0.10")));
        Assert.Empty(ReviewRecordProblems("1.0.10", FilledRecord("1.0.10").Replace("\n", "\r\n", StringComparison.Ordinal)));
    }

    [Fact]
    public void AnUnfilledOrBorrowedReviewRecordIsRefused()
    {
        string filled = FilledRecord("1.0.10");
        foreach (string section in ReviewSections)
        {
            string answer = $"## {section}\nNo change.\n";
            Assert.Equal([$"'{section}' still says TO FILL"],
                ReviewRecordProblems("1.0.10", filled.Replace(answer, $"## {section}\nTO FILL\n", StringComparison.Ordinal)));
            // A section left with its guidance comment only is empty.
            Assert.Equal([$"'{section}' is empty"],
                ReviewRecordProblems("1.0.10", filled.Replace(answer, $"## {section}\n", StringComparison.Ordinal)));
            Assert.Equal([$"'{section}' is missing"],
                ReviewRecordProblems("1.0.10", filled.Replace(answer, "No change.\n", StringComparison.Ordinal)));
        }

        // The last release's record copied without its title changed.
        Assert.Single(ReviewRecordProblems("1.0.11", filled));
    }

    [Fact]
    public void TheChecklistTemplateHasEverySectionTheRuleAsksFor()
    {
        string checklist = Read("docs", "RELEASE-CHECKLIST.md").Replace("\r\n", "\n", StringComparison.Ordinal);
        foreach (string section in ReviewSections)
        {
            Assert.Contains($"\n## {section}\n", checklist, StringComparison.Ordinal);
        }

        Assert.Matches(@"not an independent\s+audit", checklist);
        Assert.Contains("docs/RELEASE-CHECKLIST.md", Read("RELEASE.md"), StringComparison.Ordinal);
    }

    [Fact]
    public void TheMsiAsksARunningCopyToCloseAndNeverKillsIt()
    {
        string wxs = Read("installer", "Xrypt.wxs");
        Match close = Regex.Match(wxs, "<util:CloseApplication [^>]*/>");
        Assert.True(close.Success, "no util:CloseApplication in the MSI");
        Assert.Contains("Target=\"Xrypt.exe\"", close.Value, StringComparison.Ordinal);
        Assert.Contains("CloseMessage=\"yes\"", close.Value, StringComparison.Ordinal);
        Assert.Contains("RebootPrompt=\"no\"", close.Value, StringComparison.Ordinal);
        Assert.DoesNotContain("TerminateProcess", close.Value, StringComparison.Ordinal);
        Assert.DoesNotContain("<Binary ", wxs, StringComparison.Ordinal); // no custom action DLL shipped by the project
        Assert.DoesNotContain("\u2014", close.Value, StringComparison.Ordinal);
        Assert.Contains("AppMutex=Xrypt.Instance", Read("installer", "Xrypt.iss"), StringComparison.Ordinal);

        // candle compiles the util: elements, so it needs the extension as well as light (otherwise CNDL0200)
        string build = Read("tools", "build-installers.ps1");
        foreach (string tool in new[] { "candle.exe", "light.exe" })
        {
            string line = build.Split('\n').Single(l => l.Contains($"& (Join-Path $wixDir '{tool}')", StringComparison.Ordinal));
            Assert.Contains("-ext (Join-Path $wixDir 'WixUtilExtension.dll')", line, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void BothInstallersNameTheOfficialSource()
    {
        string url = Xrypt.Engine.OfficialSource.RepositoryUrl;
        string text = Xrypt.Engine.OfficialSource.RepositoryText;

        // The setup program: the publisher, support and update links, and the words on its first and last pages.
        string iss = Read("installer", "Xrypt.iss");
        Assert.Contains("AppPublisherURL=" + url, iss, StringComparison.Ordinal);
        Assert.Contains("AppSupportURL=" + url + "/issues", iss, StringComparison.Ordinal);
        Assert.Contains("AppUpdatesURL=" + Xrypt.Engine.OfficialSource.ReleasesUrl, iss, StringComparison.Ordinal);
        foreach (string label in new[] { "WelcomeLabel2=", "FinishedLabel=" })
        {
            string line = iss.Split('\n').Single(l => l.StartsWith(label, StringComparison.Ordinal));
            Assert.Contains(text, line, StringComparison.Ordinal);
        }

        // The package: the links Windows shows in Installed apps.
        string wxs = Read("installer", "Xrypt.wxs");
        Assert.Contains("Id=\"ARPURLINFOABOUT\" Value=\"" + url + "\"", wxs, StringComparison.Ordinal);
        Assert.Contains("Id=\"ARPHELPLINK\" Value=\"" + url + "/issues\"", wxs, StringComparison.Ordinal);
        Assert.Contains("Id=\"ARPURLUPDATEINFO\" Value=\"" + Xrypt.Engine.OfficialSource.ReleasesUrl + "\"", wxs, StringComparison.Ordinal);
    }

    [Fact]
    public void BothInstallersUseTheirArtFromTheRepository()
    {
        // The setup program lists its images relative to the script, one per display scale.
        string iss = Read("installer", "Xrypt.iss");
        foreach (string directive in new[] { "WizardImageFile=", "WizardSmallImageFile=" })
        {
            string line = iss.Split('\n').Single(l => l.StartsWith(directive, StringComparison.Ordinal)).Trim();
            string[] files = line[directive.Length..].Split(',');
            Assert.True(files.Length > 1, $"{directive} lists one image only");
            foreach (string file in files)
            {
                (int width, int height) = BitmapSize("installer", file.Replace('\\', '/'));
                bool isSmall = directive.StartsWith("WizardSmall", StringComparison.Ordinal);
                Assert.True(isSmall ? width == height : Math.Abs((width * 314.0 / height) - 164) < 2, $"{file} is {width}x{height}");
            }
        }

        // The package takes the banner and the dialog image at the sizes WixUI draws them.
        string wxs = Read("installer", "Xrypt.wxs");
        foreach ((string id, string file, int width, int height) in new[]
                 {
                     ("WixUIBannerBmp", "msi-banner.bmp", 493, 58),
                     ("WixUIDialogBmp", "msi-dialog.bmp", 493, 312),
                 })
        {
            Assert.Contains($"<WixVariable Id=\"{id}\" Value=\"$(var.RepoDir)\\installer\\art\\{file}\" />", wxs, StringComparison.Ordinal);
            Assert.Equal((width, height), BitmapSize("installer", "art/" + file));
        }
    }

    /// <summary>Returns the size of a 24-bit uncompressed BMP file and fails on any other format.</summary>
    private static (int Width, int Height) BitmapSize(params string[] parts)
    {
        string path = Path.Combine(new[] { Root() }.Concat(parts).ToArray());
        Assert.True(File.Exists(path), $"{path} is missing");
        byte[] bytes = File.ReadAllBytes(path);
        Assert.True(bytes.Length > 54 && bytes[0] == (byte)'B' && bytes[1] == (byte)'M', $"{path} is not a BMP file");
        Assert.Equal(24, BitConverter.ToUInt16(bytes, 28));
        Assert.Equal(0u, BitConverter.ToUInt32(bytes, 30));
        return (BitConverter.ToInt32(bytes, 18), Math.Abs(BitConverter.ToInt32(bytes, 22)));
    }
}
