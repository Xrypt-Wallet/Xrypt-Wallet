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
        Assert.Contains("tools/runtime-packs.sh check", release, StringComparison.Ordinal);
        Assert.Contains("actions/attest-build-provenance@", release, StringComparison.Ordinal);
        Assert.Contains("merge-base --is-ancestor", release, StringComparison.Ordinal);
        // No runner account in a tarball: macOS is packed in the workflow, Linux by the shared packing script.
        Assert.Contains("--uid 0 --gid 0 --uname root --gname wheel", release, StringComparison.Ordinal);
        Assert.Contains("--owner=0 --group=0 --numeric-owner", Read("tools", "pack-linux.sh"), StringComparison.Ordinal);
        Assert.Contains("--require-checksums", release, StringComparison.Ordinal);

        // CI checks the packs on every push through the two publish scripts, which run the same check after a real
        // publish, and it fails when a script leaves the lock files changed.
        string ci = Read(".github", "workflows", "ci.yml");
        Assert.Contains("./publish-linux.sh", ci, StringComparison.Ordinal);
        Assert.Contains("./publish-windows.ps1", ci, StringComparison.Ordinal);
        Assert.Contains("git diff --exit-code -- '*packages.lock.json'", ci, StringComparison.Ordinal);
        Assert.Contains("bash tools/runtime-packs.sh check", Read("publish-linux.sh"), StringComparison.Ordinal);
        Assert.Contains("& $bash tools/runtime-packs.sh check", Read("publish-windows.ps1"), StringComparison.Ordinal);
    }

    [Fact]
    public void ThePublishScriptsPutTheLockFilesBack()
    {
        // The publish restore writes entries that the lock files cannot describe. The scripts restore both files
        // whether the publish succeeded or not (a trap on exit, a finally block).
        string linux = Read("publish-linux.sh");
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
        string release = Read(".github", "workflows", "release.yml");
        string candle = release.Split('\n').Single(l => l.Contains("candle.exe\" ", StringComparison.Ordinal));
        Assert.Contains("-ext WixUtilExtension", candle, StringComparison.Ordinal);
        string light = release.Split('\n').Single(l => l.Contains("light.exe\" ", StringComparison.Ordinal));
        Assert.Contains("-ext WixUtilExtension", light, StringComparison.Ordinal);
        string localBuild = wxs.Split('\n').Single(l => l.TrimStart().StartsWith("candle ", StringComparison.Ordinal));
        Assert.Contains("-ext WixUtilExtension", localBuild, StringComparison.Ordinal);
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
