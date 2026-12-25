using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>The reproducible archives and installers (RELEASE.md): the release and anyone rebuilding them use one build
/// script, one packing script and one installer script, the SDK image is named by digest, and the packing and comparing
/// scripts do what they say. The tests that run the scripts need bash, GNU tar and Perl, so they run on Linux only.</summary>
public sealed class ReproducibleBuildTests
{
    private static readonly string[] Platforms = ["linux-x64", "osx-arm64", "win-x64"];
    private static readonly string[] Documents = ["README.md", "SECURITY.md", "CHANGELOG.md", "LICENSE", "THIRD-PARTY-NOTICES.md"];

    private static string Root() => ReleaseKeyTests.Root();

    private static string Read(params string[] parts) =>
        File.ReadAllText(Path.Combine(new[] { Root() }.Concat(parts).ToArray())).Replace("\r\n", "\n", StringComparison.Ordinal);

    [Fact]
    public void TheBuildImageIsNamedByDigestForTheSdkOfGlobalJson()
    {
        using JsonDocument json = JsonDocument.Parse(Read("global.json"));
        string sdk = json.RootElement.GetProperty("sdk").GetProperty("version").GetString()!;

        Match image = Regex.Match(Read("tools", "repro-build.sh"),
            @"^IMAGE=mcr\.microsoft\.com/dotnet/sdk:([0-9.]+)-noble@sha256:[0-9a-f]{64}$", RegexOptions.Multiline);

        Assert.True(image.Success, "tools/repro-build.sh names no SDK image by digest");
        Assert.Equal(sdk, image.Groups[1].Value);
    }

    [Fact]
    public void TheReleaseAndCiBuildEveryArchiveWithTheSharedScripts()
    {
        string build = Read("tools", "repro-build.sh");
        // The publish inside the image is the script that holds it to the lock files and the pinned runtime packs.
        Assert.Contains("\n    bash tools/publish-release.sh \"$1\"\n", build, StringComparison.Ordinal);
        Assert.Contains("\n    bash tools/pack-release.sh \"$1\" \"release/$1\" \"$2\"\n", build, StringComparison.Ordinal);
        // Committed files only: a .git folder or an earlier build's output changes the program's bytes.
        Assert.Contains("archive --format=tar", build, StringComparison.Ordinal);
        // With the monotonic clock left real, libfaketime ends some of .NET's timed waits at once and the faked build fails.
        Assert.DoesNotContain("FAKETIME_DONT_FAKE_MONOTONIC", build, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"--mount|--volume|-v\s+""?[^\s""]*:/", build);

        // The macOS program is signed on Linux, and the script that publishes it checks that signature.
        Assert.Contains("if [ \"$RID\" = osx-arm64 ]; then", Read("tools", "publish-release.sh"), StringComparison.Ordinal);
        Assert.Contains("\n    bash tools/check-mac-signature.sh \"$OUT/$PROGRAM\"\n", Read("tools", "publish-release.sh"), StringComparison.Ordinal);

        string release = Read(".github", "workflows", "release.yml");
        Assert.Contains("run: bash tools/repro-build.sh --rid ${{ matrix.rid }} --output \"dist/Xrypt-", release, StringComparison.Ordinal);
        Assert.Equal(Platforms.Order(), Matrix(release).Order());
        // Nothing in the workflow compiles or packs a program itself, and no package waits for a Mac, which GitHub often has none of.
        Assert.DoesNotContain("dotnet publish", release, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"\btar [^\n]*-c|\b7z a\b|Compress-Archive", release);
        Assert.DoesNotContain("macos-", release.Replace("(macos-15-intel)", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);

        string ci = Read(".github", "workflows", "ci.yml");
        Assert.Contains("name: Reproducible archive (${{ matrix.rid }}, two builds compared)\n", ci, StringComparison.Ordinal);
        Assert.Equal(Platforms.Order(), Matrix(ci).Order());
        Assert.Contains("bash tools/repro-build.sh --rid ${{ matrix.rid }} --output \"$FIRST\"", ci, StringComparison.Ordinal);
        Assert.Contains("bash tools/verify-reproducible.sh \"$FIRST\" --build-dir ", ci, StringComparison.Ordinal);
        foreach (string rid in Platforms)
        {
            Assert.Contains($"\"Reproducible archive ({rid}, two builds compared)\"", release, StringComparison.Ordinal); // the release waits for the two builds to match
        }

        static string[] Matrix(string workflow) =>
            Regex.Match(workflow, @"\n +rid: \[([^\]]+)\]").Groups[1].Value.Split(',', StringSplitOptions.TrimEntries);
    }

    [Fact]
    public void TheReleaseAndCiBuildTheInstallersFromTheZipWithTheSharedScript()
    {
        const string Job = "Reproducible installers (two builds compared)";
        string release = Read(".github", "workflows", "release.yml");
        Assert.Contains("./tools/build-installers.ps1 -Zip ", release, StringComparison.Ordinal);
        Assert.DoesNotMatch(@"(?i)iscc|candle|light\.exe", release); // no second way to build them
        Assert.Contains($"\"{Job}\"", release, StringComparison.Ordinal);
        Assert.Contains("needs: [plan, publish, installers, e2e-windows, extension]", release, StringComparison.Ordinal);

        string ci = Read(".github", "workflows", "ci.yml");
        Assert.Contains($"name: {Job}\n", ci, StringComparison.Ordinal);
        Assert.Contains("tzutil /s ", ci, StringComparison.Ordinal);
        Assert.Equal(2, Regex.Matches(ci, @"tools/build-installers\.ps1""? -Zip ").Count);

        // Two builds of the same files are one package to Windows Installer, and a build of other files is another one: both
        // codes come from the script, which makes them from a hash of the content. WiX would make them random.
        string wxs = Read("installer", "Xrypt.wxs");
        Assert.Contains("<Product Id=\"$(var.ProductCode)\"", wxs, StringComparison.Ordinal);
        Assert.Contains("<Package Id=\"$(var.PackageCode)\"", wxs, StringComparison.Ordinal);
        Assert.DoesNotContain("=\"*\"", wxs, StringComparison.Ordinal);
        string script = Read("tools", "build-installers.ps1");
        Assert.Contains("$product = Get-ContentGuid 'product'", script, StringComparison.Ordinal);
        Assert.Contains("$package = Get-ContentGuid 'package'", script, StringComparison.Ordinal);
        string parts = Regex.Match(script, @"\$parts = .*?Join-Path \$root \$_ \}\)", RegexOptions.Singleline).Value;
        string[] sources = Regex.Matches(wxs, @"\$\(var\.RepoDir\)\\([^""]+)").Select(m => m.Groups[1].Value).ToArray();
        Assert.NotEmpty(sources);
        foreach (string source in sources.Append(@"installer\Xrypt.wxs"))
        {
            Assert.Contains($"'{source}'", parts, StringComparison.Ordinal); // every file of the repository in the package counts
        }

        string[] packed = Regex.Matches(wxs, @"\$\(var\.SourceDir\)\\([^""]+)").Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(Documents.Append("Xrypt.exe").Order(StringComparer.Ordinal), packed);
        Assert.Contains($"$files = @({string.Join(", ", packed.Select(f => $"'{f}'"))})", script, StringComparison.Ordinal);
    }

    [Fact]
    public void PackingTheSameFilesGivesTheSameBytesWhateverTheirTimesAndModesWere()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string first = box.Published("one");
        string second = box.Published("two");
        foreach (string file in Directory.GetFiles(first))
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.SetLastWriteTimeUtc(file, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        }

        foreach (string file in Directory.GetFiles(second))
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        }

        const long Epoch = 1700000000;
        byte[] a = File.ReadAllBytes(box.Pack(first, Epoch, "a.tar.gz"));
        byte[] b = File.ReadAllBytes(box.Pack(second, Epoch, "b.tar.gz"));

        Assert.Equal(a, b);
        // The gzip header: no name or other field (flags 0) and no time.
        Assert.Equal(new byte[] { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0 }, a[..8]);

        List<PosixTarEntry> entries = Entries(a);
        Assert.Equal(Documents.Append("Xrypt").Order(StringComparer.Ordinal), entries.Select(e => e.Name));
        foreach (PosixTarEntry entry in entries)
        {
            Assert.Equal((0, 0, "", ""), (entry.Uid, entry.Gid, entry.UserName, entry.GroupName));
            Assert.Equal(Epoch, entry.ModificationTime.ToUnixTimeSeconds());
            UnixFileMode expected = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            if (entry.Name == "Xrypt")
            {
                expected |= UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;
            }

            Assert.Equal(expected, entry.Mode);
        }
    }

    [Fact]
    public void PackingNeedsTheCommitsTimeAndEveryFile()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string published = box.Published("one");
        string output = Path.Combine(box.Dir, "a.tar.gz");

        // Unset or empty: tar would take an empty time with a warning and stamp the files with a nonsense one.
        foreach (string? epoch in new[] { null, "" })
        {
            (int refused, string why) = box.Run("tools/pack-release.sh", epoch, "linux-x64", published, output);
            Assert.NotEqual(0, refused);
            Assert.Contains("set SOURCE_DATE_EPOCH", why, StringComparison.Ordinal);
            Assert.False(File.Exists(output));
        }

        File.Delete(Path.Combine(published, "LICENSE"));
        (int code, string text) = box.Run("tools/pack-release.sh", "1700000000", "linux-x64", published, output);
        Assert.NotEqual(0, code);
        Assert.Contains("LICENSE is missing", text, StringComparison.Ordinal);
        Assert.False(File.Exists(output));

        (code, text) = box.Run("tools/pack-release.sh", "1700000000", "osx-x64", published, output);
        Assert.NotEqual(0, code);
        Assert.Contains("no release archive for osx-x64", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheWindowsZipIsTheSameWhateverTheTimesOfItsFilesWere()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string first = box.Published("one");
        string second = box.Published("two");
        foreach (string file in Directory.GetFiles(second))
        {
            File.SetLastWriteTimeUtc(file, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        }

        const long Epoch = 1700000000;
        string a = box.Pack(first, Epoch, "a-win-x64.zip");
        string b = box.Pack(second, Epoch, "b-win-x64.zip");
        Assert.Equal(File.ReadAllBytes(a), File.ReadAllBytes(b));

        using (ZipArchive zip = ZipFile.OpenRead(a))
        {
            Assert.Equal(Documents.Append("Xrypt.exe").Order(StringComparer.Ordinal), zip.Entries.Select(e => e.FullName));
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Epoch).DateTime, entry.LastWriteTime.DateTime); // a zip keeps a wall clock
                Assert.Equal(0, entry.ExternalAttributes);
                using var content = new MemoryStream();
                using (Stream stream = entry.Open())
                {
                    stream.CopyTo(content);
                }

                Assert.Equal(File.ReadAllBytes(Path.Combine(first, entry.FullName)), content.ToArray());
            }
        }

        // The comparison reads a zip as well, and names what differs.
        (int code, string text) = box.Compare(a, b);
        Assert.True(code == 0 && text.StartsWith("identical:", StringComparison.Ordinal), text);
        File.AppendAllText(Path.Combine(second, "README.md"), "more\n");
        (code, text) = box.Compare(a, box.Pack(second, Epoch, "c-win-x64.zip"));
        Assert.Equal(1, code);
        Assert.Contains("differs: README.md (content", text, StringComparison.Ordinal);
        Assert.DoesNotContain("differs: LICENSE", text, StringComparison.Ordinal);
        (code, text) = box.Compare(a, box.Pack(first, Epoch + 2, "d-win-x64.zip"));
        Assert.Equal(1, code);
        Assert.Contains("differs: Xrypt.exe (same content", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheComparisonAsksForThePlatformWhenTheNameDoesNotSayIt()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string archive = box.Pack(box.Published("one"), 1700000000, "renamed.tar.gz");
        (int code, string text) = box.Run("tools/verify-reproducible.sh", null, archive);
        Assert.Equal(2, code);
        Assert.Contains("add --rid", text, StringComparison.Ordinal);
    }

    [Fact]
    public void TheComparisonNamesEachDifference()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string published = box.Published("one");
        string baseline = box.Pack(published, 1700000000, "published.tar.gz");

        (int code, string text) = box.Compare(baseline, box.Pack(published, 1700000000, "same.tar.gz"));
        Assert.True(code == 0 && text.StartsWith("identical:", StringComparison.Ordinal), text);

        // One changed document: it is named, and nothing else is.
        string changed = box.Published("changed");
        File.AppendAllText(Path.Combine(changed, "README.md"), "more\n");
        (code, text) = box.Compare(baseline, box.Pack(changed, 1700000000, "changed.tar.gz"));
        Assert.Equal(1, code);
        Assert.Contains("differs: README.md (content", text, StringComparison.Ordinal);
        Assert.DoesNotContain("differs: Xrypt", text, StringComparison.Ordinal);
        Assert.DoesNotContain("differs: LICENSE", text, StringComparison.Ordinal);

        // The same files with another time.
        (code, text) = box.Compare(baseline, box.Pack(published, 1700000001, "later.tar.gz"));
        Assert.Equal(1, code);
        Assert.Contains("differs: Xrypt (same content", text, StringComparison.Ordinal);
        Assert.Contains("differs: LICENSE (same content", text, StringComparison.Ordinal);

        // A file that one archive does not hold.
        string shorter = Path.Combine(box.Dir, "shorter.tar.gz");
        Assert.Equal(0, box.Shell($"tar -C '{published}' -czf '{shorter}' Xrypt README.md SECURITY.md CHANGELOG.md THIRD-PARTY-NOTICES.md extra").Code);
        (code, text) = box.Compare(baseline, shorter);
        Assert.Equal(1, code);
        Assert.Contains("only in the published archive: LICENSE", text, StringComparison.Ordinal);
        Assert.Contains("only in the rebuilt archive: extra", text, StringComparison.Ordinal);

        // The same tar, compressed harder.
        string framing = Path.Combine(box.Dir, "framing.tar.gz");
        Assert.Equal(0, box.Shell($"gzip -dc '{baseline}' | gzip -9 -n > '{framing}'").Code);
        (code, text) = box.Compare(baseline, framing);
        Assert.Equal(1, code);
        Assert.Contains("every file is the same", text, StringComparison.Ordinal);

        // Something that is not an archive cannot be compared, which is not the same as a difference.
        string junk = Path.Combine(box.Dir, "junk.tar.gz");
        File.WriteAllText(junk, "not an archive");
        Assert.Equal(2, box.Compare(junk, baseline).Code);
    }

    /// <summary>tools/runtime-packs.sh reads a package with Perl where there is neither unzip nor Python, as in the SDK
    /// image the Linux archive is built in. The functions are cut out of the script and run on a zip made here.</summary>
    [Fact]
    public void ThePackCheckCanReadAPackageWithPerl()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var box = new Scratch();
        string zip = Path.Combine(box.Dir, "pack.nupkg");
        byte[] stub = RandomNumberGenerator.GetBytes(200_000);
        using (ZipArchive archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            using Stream stream = archive.CreateEntry("runtimes/linux-x64/native/singlefilehost").Open();
            stream.Write(stub);
        }

        string script = Path.Combine(Root(), "tools", "runtime-packs.sh");
        string functions = $"set -o pipefail; eval \"$(sed -n '/^zip_has() {{/,/^}}/p;/^zip_cat() {{/,/^}}/p' '{script}')\"; ZIP=perl; ";
        string extracted = Path.Combine(box.Dir, "extracted");

        Assert.Equal(0, box.Shell(functions + $"zip_has '{zip}' runtimes/linux-x64/native/singlefilehost").Code);
        Assert.NotEqual(0, box.Shell(functions + $"zip_has '{zip}' runtimes/linux-x64/native/apphost").Code);
        Assert.Equal(0, box.Shell(functions + $"zip_cat '{zip}' runtimes/linux-x64/native/singlefilehost > '{extracted}'").Code);
        Assert.Equal(stub, File.ReadAllBytes(extracted));
        Assert.NotEqual(0, box.Shell(functions + $"zip_cat '{zip}' runtimes/linux-x64/native/apphost > '{extracted}'").Code);

        // And the script picks Perl when it is the only reader.
        string reader = $"eval \"$(sed -n '/^zip_reader() {{/,/^}}/p' '{script}')\"; "
                        + "command() { case \"$2\" in unzip|python3|python) return 1 ;; *) builtin command \"$@\" ;; esac; }; zip_reader";
        Assert.Equal((0, "perl\n"), box.Shell(reader));
    }

    private static List<PosixTarEntry> Entries(byte[] archive)
    {
        using var reader = new TarReader(new GZipStream(new MemoryStream(archive), CompressionMode.Decompress));
        var entries = new List<PosixTarEntry>();
        while (reader.GetNextEntry(copyData: true) is { } entry)
        {
            entries.Add(Assert.IsAssignableFrom<PosixTarEntry>(entry));
        }

        return entries;
    }

    /// <summary>A temporary folder with published-program folders, and the repository's scripts run against them.</summary>
    private sealed class Scratch : IDisposable
    {
        private readonly byte[] _program = RandomNumberGenerator.GetBytes(100_000);

        public Scratch() => Directory.CreateDirectory(Dir);

        public string Dir { get; } = Path.Combine(Path.GetTempPath(), "xr-" + Guid.NewGuid().ToString("N")[..8]);

        /// <summary>A folder as tools/publish-release.sh leaves it: the program (under both its names here), the documents, and a
        /// file that does not ship.</summary>
        public string Published(string name)
        {
            string folder = Path.Combine(Dir, name);
            Directory.CreateDirectory(folder);
            File.WriteAllBytes(Path.Combine(folder, "Xrypt"), _program);
            File.WriteAllBytes(Path.Combine(folder, "Xrypt.exe"), _program);
            foreach (string doc in Documents)
            {
                File.WriteAllText(Path.Combine(folder, doc), doc + " text\n");
            }

            File.WriteAllText(Path.Combine(folder, "extra"), "not shipped\n");
            return folder;
        }

        public string Pack(string published, long epoch, string name)
        {
            string output = Path.Combine(Dir, name);
            string rid = name.EndsWith(".zip", StringComparison.Ordinal) ? "win-x64" : "linux-x64";
            (int code, string text) = Run("tools/pack-release.sh", epoch.ToString(System.Globalization.CultureInfo.InvariantCulture), rid, published, output);
            Assert.True(code == 0, text);
            return output;
        }

        public (int Code, string Text) Compare(string published, string rebuilt) =>
            Run("tools/verify-reproducible.sh", null, published, "--compare-with", rebuilt);

        public (int Code, string Text) Run(string script, string? epoch, params string[] args) =>
            Start(new[] { Path.Combine(Root(), script) }.Concat(args), epoch);

        public (int Code, string Text) Shell(string command) => Start(["-c", command], null);

        private static (int Code, string Text) Start(IEnumerable<string> args, string? epoch)
        {
            var info = new ProcessStartInfo("bash") { RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (string arg in args)
            {
                info.ArgumentList.Add(arg);
            }

            info.Environment.Remove("SOURCE_DATE_EPOCH");
            if (epoch is not null)
            {
                info.Environment["SOURCE_DATE_EPOCH"] = epoch;
            }

            using Process process = Process.Start(info)!;
            Task<string> errors = process.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return (process.ExitCode, output + errors.Result);
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Dir, recursive: true);
            }
            catch (IOException)
            {
                // a test folder under the temporary folder
            }
        }
    }
}
