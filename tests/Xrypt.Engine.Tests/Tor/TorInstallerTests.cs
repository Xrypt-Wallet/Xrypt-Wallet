using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Tests.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Runs the Tor installer end to end against a fake torproject.org: an update channel naming a version, a
/// checksum list with a detached signature by a test key the installer is told to trust, and a real .tar.gz in
/// the Expert Bundle layout, including parts tor does not need and entries that try to escape the install
/// folder. Every failure must leave nothing installed.
/// </summary>
[Collection(PinPolicyCollection.Name)]
public sealed partial class TorInstallerTests : IDisposable
{
    private const string Version = "15.0.30";
    private const string Platform = "linux-x86_64";
    private const string Channel = "https://updates.example.test/release/";
    private const string Dist = "https://dist.example.test/torbrowser/";

    private static readonly byte[] TorBytes = Encoding.ASCII.GetBytes("#!/bin/sh\necho 'Tor version 9.9.9.99.'\n");

    private readonly string _root = Path.Combine(Path.GetTempPath(), "xrt-tor-installer-test-" + Guid.NewGuid().ToString("N"));
    private readonly TestPgp _signer = new();

    public void Dispose()
    {
        _signer.Dispose();
        try { Directory.Delete(_root, recursive: true); } catch (DirectoryNotFoundException) { }
    }

    private static string Tor => TorInstaller.TorFileName;

    [Fact]
    public async Task InstallsOnlyWhatTorNeedsAndRecordsWhereItCameFrom()
    {
        byte[] archive = Bundle();
        FakeServer server = Serve(archive);
        var stages = new List<InstallStage>();

        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(p => stages.Add(p.Stage)), default);

        string dir = Path.Combine(_root, "v" + Version);
        Assert.Equal(Path.Combine(dir, Tor), installed.Path);
        Assert.Equal(Version, installed.Version);
        Assert.Equal(TorBytes, File.ReadAllBytes(installed.Path));
        Assert.Equal(
            new[] { "geoip", "geoip6", "install.json", "libevent-2.1.so.7", Tor }.OrderBy(n => n, StringComparer.Ordinal),
            Directory.EnumerateFiles(dir).Select(Path.GetFileName).OrderBy(n => n, StringComparer.Ordinal));
        Assert.False(File.Exists(Path.Combine(_root, "escaped")));
        Assert.False(File.Exists(Path.Combine(Path.GetDirectoryName(_root)!, "escaped")));
        string manifest = File.ReadAllText(Path.Combine(dir, "install.json"));
        Assert.Contains(Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant(), manifest);
        Assert.Contains(TorSigningKeys.TorBrowserSigningSubkey, manifest);
        Assert.Equal(
            new[]
            {
                InstallStage.FetchingList, InstallStage.CheckingSignature, InstallStage.Downloading, InstallStage.CheckingChecksum,
                InstallStage.Extracting, InstallStage.Testing, InstallStage.Done,
            },
            stages.Distinct());
        Assert.Equal(installed.Path, TorInstaller.FindInstalled(_root));
        Assert.Equal(installed.Path, TorInstaller.FindInstalledVerified(_root));
        AssertNoStagingLeft();
    }

    /// <summary>
    /// Checks, as for monero-wallet-rpc, that the trial run of the verified download is exempt from the app's pin
    /// policy (ReleaseVerifier.Policy). The download has no install.json or pin yet, and applying the policy
    /// would fail every Tor install. The installer's own probe runs the staged file, a script on Linux and macOS.
    /// </summary>
    [Fact]
    public async Task TheStagedDownloadIsExemptFromThePinPolicy()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // the staged program is a shell script
        }

        FakeServer server = Serve(Bundle());
        var installer = new TorInstaller(_root, proxyAddress: null) // the default probe, without ProbeBinary
        {
            UpdateChannel = new Uri(Channel),
            Distribution = new Uri(Dist),
            TrustedKeysForTesting = [_signer.Key],
            HandlerForTesting = () => server,
            PlatformForTesting = Platform,
        };

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = _ => null }; // no program chosen in Settings
        try
        {
            InstalledTor installed = await installer.InstallAsync(null, default);
            Assert.StartsWith("Tor version", installed.VersionLine, StringComparison.Ordinal);
            TorInstaller.EnsureMatchesManifest(installed.Path); // checked against its install.json rather than a pin
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public async Task ArchiveNotMatchingTheSignedChecksumIsDiscarded()
    {
        FakeServer server = Serve(Bundle(), serveInstead: Bundle(torBytes: "malware"u8.ToArray()));

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("does not match the checksum Tor Project signed", ex.Message);
        AssertNothingInstalled();
    }

    [Fact]
    public async Task ListSignedBySomeoneElseInstallsNothingAndDownloadsNothing()
    {
        using var stranger = new TestPgp();
        FakeServer server = Serve(Bundle(), listSigner: stranger);

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("no valid signature", ex.Message);
        Assert.Contains("Nothing was installed", ex.Message);
        Assert.DoesNotContain(server.Requests, r => r.EndsWith(".tar.gz", StringComparison.Ordinal));
        AssertNothingInstalled();
    }

    [Fact]
    public async Task OlderThanAlreadyInstalledIsRefused()
    {
        string keep = Directory.CreateDirectory(Path.Combine(_root, "v15.1.2")).FullName;
        File.WriteAllBytes(Path.Combine(keep, Tor), TorBytes);
        FakeServer server = Serve(Bundle());

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("newer", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(server.Requests, r => r.EndsWith(".tar.gz", StringComparison.Ordinal));
        Assert.Equal(Path.Combine(keep, Tor), TorInstaller.FindInstalled(_root));
    }

    [Fact]
    public async Task BelowTheBuiltInMinimumIsRefused()
    {
        FakeServer server = Serve(Bundle(), version: "14.5.9");

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("minimum", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(server.Requests, r => r.Contains("sha256sums", StringComparison.Ordinal));
        AssertNothingInstalled();
    }

    [Fact]
    public async Task AVersionThatIsNotAPlainNumberNeverBecomesAUrl()
    {
        FakeServer server = Serve(Bundle(), version: "15.0.30/../../evil");

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("version", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(server.Requests); // only the update channel, nothing after it
        AssertNothingInstalled();
    }

    [Fact]
    public async Task BundleWithoutTorInstallsNothing()
    {
        FakeServer server = Serve(Bundle(includeTor: false));

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("not in the downloaded Tor Expert Bundle", ex.Message);
        AssertNothingInstalled();
    }

    [Fact]
    public async Task TorThatDoesNotRunIsNotInstalled()
    {
        FakeServer server = Serve(Bundle());
        TorInstaller installer = Installer(server, probe: (_, _) => throw new InvalidOperationException("exec format error"));

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => installer.InstallAsync(null, default));

        Assert.Contains("did not run on this system", ex.Message);
        AssertNothingInstalled();
    }

    [Fact]
    public async Task ANewerInstallReplacesOlderVersions()
    {
        string old = Directory.CreateDirectory(Path.Combine(_root, "v15.0.20")).FullName;
        File.WriteAllBytes(Path.Combine(old, Tor), TorBytes);

        InstalledTor installed = await Installer(Serve(Bundle())).InstallAsync(null, default);

        Assert.False(Directory.Exists(old));
        Assert.Equal(installed.Path, TorInstaller.FindInstalled(_root));
    }

    [Fact]
    public void FindInstalledPicksTheNewestVersionThatHasTor()
    {
        foreach (string v in new[] { "15.0.9", "15.0.24", "15.0.10" })
        {
            string dir = Directory.CreateDirectory(Path.Combine(_root, "v" + v)).FullName;
            File.WriteAllBytes(Path.Combine(dir, Tor), TorBytes);
        }

        Directory.CreateDirectory(Path.Combine(_root, "v16.0")); // an empty folder left by an interrupted install
        Assert.Equal(Path.Combine(_root, "v15.0.24", Tor), TorInstaller.FindInstalled(_root));
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Null(TorInstaller.FindInstalled(Path.Combine(_root, "missing")));
    }

    [Fact]
    public void InstallFolderMustBeAFullPath() =>
        Assert.Throws<ArgumentException>(() => new TorInstaller("relative/folder", null));

    [Fact]
    public async Task VerifiedLookupAndLaunchCheckRejectTamperedOrAddedFiles()
    {
        FakeServer server = Serve(Bundle());
        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        string dir = Path.GetDirectoryName(installed.Path)!;

        TorInstaller.EnsureMatchesManifest(installed.Path);
        Assert.Equal(installed.Path, TorInstaller.FindInstalledVerified(_root));

        string rogueLib = Path.Combine(dir, "libevil.so");
        File.WriteAllBytes(rogueLib, "pwn"u8.ToArray());
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
        File.Delete(rogueLib);

        TorInstaller.EnsureMatchesManifest(installed.Path);

        string library = Path.Combine(dir, "libevent-2.1.so.7");
        byte[] originalLibrary = File.ReadAllBytes(library);
        File.WriteAllBytes(library, "tampered"u8.ToArray());
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
        File.WriteAllBytes(library, originalLibrary);

        File.WriteAllText(Path.Combine(dir, "install.json"), "{not-json");
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
    }

    /// <summary>Checks that any unlisted entry beside tor fails, whatever its name or kind, because the loader may
    /// be asked for any name. The folder may hold only tor, install.json and the files the manifest lists, as for
    /// monero-wallet-rpc.</summary>
    [Fact]
    public async Task AnythingUnlistedBesideTorFailsTheCheck()
    {
        FakeServer server = Serve(Bundle());
        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        string dir = Path.GetDirectoryName(installed.Path)!;
        TorInstaller.EnsureMatchesManifest(installed.Path);

        string planted = Path.Combine(dir, "torrc-defaults");
        File.WriteAllText(planted, "SocksPort 0.0.0.0:9050");
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
        File.Delete(planted);

        string folder = Directory.CreateDirectory(Path.Combine(dir, Tor + ".local")).FullName;
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
        Directory.Delete(folder);

        TorInstaller.EnsureMatchesManifest(installed.Path);
        Assert.Equal(installed.Path, TorInstaller.FindInstalledVerified(_root));
    }

    [Fact]
    public async Task ReinstallRemovesStraySubdirectoryFromVersionFolder()
    {
        FakeServer server = Serve(Bundle());
        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        string dir = Path.GetDirectoryName(installed.Path)!;

        string rogueSubdir = Directory.CreateDirectory(Path.Combine(dir, "tor.local")).FullName;
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));

        await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        Assert.False(Directory.Exists(rogueSubdir));
        TorInstaller.EnsureMatchesManifest(installed.Path);
        Assert.Equal(installed.Path, TorInstaller.FindInstalledVerified(_root));
    }

    /// <summary>Checks that where the file system distinguishes case, an "INSTALL.JSON" beside tor counts as an extra
    /// file, so a reinstall replaces the folder instead of keeping it as an identical release.</summary>
    [Fact]
    public async Task ReinstallRemovesAFileNamedLikeTheManifestInAnotherCase()
    {
        FakeServer server = Serve(Bundle());
        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        if (FileSystemCase.IgnoresCase(Path.GetDirectoryName(installed.Path)!))
        {
            return; // names in any case refer to one file there (Windows, macOS by default)
        }

        string planted = Path.Combine(Path.GetDirectoryName(installed.Path)!, "INSTALL.JSON");
        File.WriteAllText(planted, "{}");
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));

        await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        Assert.False(File.Exists(planted));
        TorInstaller.EnsureMatchesManifest(installed.Path);
    }

    [Fact]
    public void FindInstalledVerifiedFailsClosedWhenNewestIsInvalidOrBelowMinimum()
    {
        string oldDir = Directory.CreateDirectory(Path.Combine(_root, "v14.9.9")).FullName;
        File.WriteAllBytes(Path.Combine(oldDir, Tor), TorBytes);
        string hash = Convert.ToHexString(SHA256.HashData(TorBytes)).ToLowerInvariant();
        File.WriteAllText(Path.Combine(oldDir, "install.json"), $"{{\"torSha256\":\"{hash}\"}}");
        Assert.Null(TorInstaller.FindInstalledVerified(_root));

        string validDir = Directory.CreateDirectory(Path.Combine(_root, "v15.0.30")).FullName;
        string validBin = Path.Combine(validDir, Tor);
        File.WriteAllBytes(validBin, TorBytes);
        File.WriteAllText(Path.Combine(validDir, "install.json"), $"{{\"torSha256\":\"{hash}\"}}");
        Assert.Equal(validBin, TorInstaller.FindInstalledVerified(_root));

        string tamperedNewer = Directory.CreateDirectory(Path.Combine(_root, "v15.1.0")).FullName;
        File.WriteAllBytes(Path.Combine(tamperedNewer, Tor), Encoding.ASCII.GetBytes("tampered"));
        File.WriteAllText(Path.Combine(tamperedNewer, "install.json"), $"{{\"torSha256\":\"{hash}\"}}");
        Assert.Null(TorInstaller.FindInstalledVerified(_root));
    }

    /// <summary>Checks that only tor and its libraries are executable, and the GeoIP data is not.</summary>
    [Fact]
    public async Task OnlyTorAndItsLibrariesAreExecutable()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows has no file modes
        }

        FakeServer server = Serve(Bundle());
        InstalledTor installed = await Installer(server).InstallAsync(new SyncProgress(_ => { }), default);
        string dir = Path.GetDirectoryName(installed.Path)!;

        const UnixFileMode Run = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        const UnixFileMode Read = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        Assert.Equal(Run, File.GetUnixFileMode(installed.Path));
        Assert.Equal(Run, File.GetUnixFileMode(Path.Combine(dir, "libevent-2.1.so.7")));
        Assert.Equal(Read, File.GetUnixFileMode(Path.Combine(dir, "geoip")));
        Assert.Equal(Read, File.GetUnixFileMode(Path.Combine(dir, "geoip6")));
    }

    // Helpers.

    private TorInstaller Installer(FakeServer server, Func<string, CancellationToken, Task<string>>? probe = null) =>
        new(_root, proxyAddress: null)
        {
            UpdateChannel = new Uri(Channel),
            Distribution = new Uri(Dist),
            TrustedKeysForTesting = [_signer.Key],
            HandlerForTesting = () => server,
            PlatformForTesting = Platform,
            ProbeBinary = probe ?? ((_, _) => Task.FromResult("Tor version 9.9.9.99.")),
        };

    /// <summary>Creates a fake torproject.org whose update channel names <paramref name="version"/> and whose release
    /// folder holds a signed checksum list naming <paramref name="archive"/>, plus that archive or a replacement.</summary>
    private FakeServer Serve(byte[] archive, byte[]? serveInstead = null, TestPgp? listSigner = null, string version = Version,
        uint? signedUnix = null)
    {
        string bundle = TorReleaseList.BundleFileName(Platform, version);
        string sums =
            new string('1', 64) + "  tor-browser-linux-x86_64-" + version + ".tar.xz\n" +
            Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant() + "  " + bundle + "\n" +
            new string('2', 64) + "  tor-expert-bundle-windows-x86_64-" + version + ".tar.gz\n";
        byte[] sumsBytes = Encoding.UTF8.GetBytes(sums);

        var server = new FakeServer();
        server.Routes[Channel + TorReleaseList.UpdateJsonName(Platform)] = Encoding.UTF8.GetBytes($$"""{"version":"{{version}}","binary":"ignored"}""");
        server.Routes[$"{Dist}{version}/sha256sums-signed-build.txt"] = sumsBytes;
        server.Routes[$"{Dist}{version}/sha256sums-signed-build.txt.asc"] = Encoding.ASCII.GetBytes((listSigner ?? _signer).DetachedSign(sumsBytes, createdUnixOverride: signedUnix));
        server.Routes[$"{Dist}{version}/{bundle}"] = serveInstead ?? archive;
        return server;
    }

    /// <summary>Builds a .tar.gz in the Expert Bundle layout, with extras the installer must skip.</summary>
    private static byte[] Bundle(bool includeTor = true, byte[]? torBytes = null)
    {
        using var tar = new MemoryStream();
        using (var writer = new TarWriter(tar, TarEntryFormat.Gnu, leaveOpen: true))
        {
            void File(string name, byte[] content) =>
                writer.WriteEntry(new GnuTarEntry(TarEntryType.RegularFile, name) { DataStream = new MemoryStream(content) });

            writer.WriteEntry(new GnuTarEntry(TarEntryType.Directory, "data/"));
            File("data/geoip", "geoip v4"u8.ToArray());
            File("data/geoip6", "geoip v6"u8.ToArray());
            File("data/torrc-defaults", "ClientOnly 1"u8.ToArray());
            File("docs/tor.txt", "license"u8.ToArray());
            writer.WriteEntry(new GnuTarEntry(TarEntryType.Directory, "tor/"));
            if (includeTor)
            {
                File("tor/" + Tor, torBytes ?? TorBytes);
            }

            File("tor/libevent-2.1.so.7", "lib"u8.ToArray());
            File("tor/pluggable_transports/lyrebird", "pt"u8.ToArray());
            File("tor/../escaped", "out of the folder"u8.ToArray());
            File("../escaped", "out of the folder"u8.ToArray());
            File("debug/tor", "debug build"u8.ToArray());
        }

        using var gz = new MemoryStream();
        using (var compressor = new GZipStream(gz, CompressionLevel.Fastest, leaveOpen: true))
        {
            compressor.Write(tar.ToArray());
        }

        return gz.ToArray();
    }

    private void AssertNothingInstalled()
    {
        Assert.Null(TorInstaller.FindInstalled(_root));
        Assert.False(Directory.Exists(_root) && Directory.EnumerateDirectories(_root, "v*").Any());
        AssertNoStagingLeft();
    }

    private void AssertNoStagingLeft() =>
        Assert.False(Directory.Exists(_root) && Directory.EnumerateDirectories(_root, ".staging-*").Any());

    private sealed class FakeServer : HttpMessageHandler
    {
        public Dictionary<string, byte[]> Routes { get; } = new();

        public List<string> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string url = request.RequestUri!.ToString();
            lock (Requests)
            {
                Requests.Add(url);
            }

            return Task.FromResult(Routes.TryGetValue(url, out byte[]? body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound) { ReasonPhrase = "Not Found" });
        }
    }

    private sealed class SyncProgress(Action<InstallProgress> report) : IProgress<InstallProgress>
    {
        public void Report(InstallProgress value) => report(value);
    }
}
