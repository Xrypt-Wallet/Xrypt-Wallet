using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Runs the Tor installer (the fake torproject.org of <see cref="TorInstallerTests"/>) on a bundle that carries the bridge
/// transports: only lyrebird and pt_config.json are installed, their hashes are recorded and checked again before every
/// start, an install made before them keeps working without bridges, and the same release is replaced by one that has
/// them.
/// </summary>
public sealed partial class TorInstallerTests
{
    private static readonly byte[] LyrebirdBytes = Encoding.ASCII.GetBytes("#!/bin/sh\necho 'lyrebird 0.10.0'\n");

    private static string Lyrebird => TorTransports.LyrebirdFileName;

    private string Transports => Path.Combine(_root, "v" + Version, TorTransports.FolderName);

    [Fact]
    public async Task TheTransportAndItsConfigAreInstalledAndRecorded()
    {
        byte[] archive = BridgeBundle();
        var probed = new List<string>();
        InstalledTor installed = await BridgeInstaller(Serve(archive), probed).InstallAsync(null, default);

        string dir = Path.GetDirectoryName(installed.Path)!;
        Assert.Equal([TorTransports.FolderName], Directory.EnumerateDirectories(dir).Select(Path.GetFileName));
        Assert.Equal(
            new[] { Lyrebird, TorTransports.ConfigName }.Order(StringComparer.Ordinal),
            Directory.EnumerateFileSystemEntries(Transports).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Equal(LyrebirdBytes, File.ReadAllBytes(Path.Combine(Transports, Lyrebird)));
        Assert.Equal(Encoding.UTF8.GetBytes(RealPtConfig.Linux), File.ReadAllBytes(Path.Combine(Transports, TorTransports.ConfigName)));
        Assert.Equal(
            new[] { "geoip", "geoip6", "install.json", "libevent-2.1.so.7", Tor }.Order(StringComparer.Ordinal),
            Directory.EnumerateFiles(dir).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.False(File.Exists(Path.Combine(_root, "x")) || File.Exists(Path.Combine(dir, "x")) || File.Exists(Path.Combine(Path.GetDirectoryName(_root)!, "x")));

        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "install.json")));
        JsonElement transports = manifest.RootElement.GetProperty("transports");
        Assert.Equal(Hex(LyrebirdBytes), transports.GetProperty(Lyrebird).GetString());
        Assert.Equal(Hex(Encoding.UTF8.GetBytes(RealPtConfig.Linux)), transports.GetProperty(TorTransports.ConfigName).GetString());
        Assert.Equal(2, transports.EnumerateObject().Count());

        Assert.Single(probed); // the staged copy ran, before the move
        Assert.StartsWith(Path.Combine(_root, ".staging-"), probed[0], StringComparison.Ordinal);
        Assert.EndsWith(Path.Combine("tor", TorTransports.FolderName, Lyrebird), probed[0], StringComparison.Ordinal);

        TorInstaller.EnsureMatchesManifest(installed.Path);
        Assert.True(TorInstaller.RecordsTransports(installed.Path));
        TorTransportSet set = TorInstaller.TransportsFor(installed.Path)!;
        Assert.Equal(Path.Combine(Transports, Lyrebird), set.Lyrebird);
        Assert.Equal(["meek_lite", "obfs4", "snowflake", "webtunnel"], set.Available.Order(StringComparer.Ordinal));
        Assert.Equal(7, set.BuiltIn["obfs4"].Count);
        AssertNoStagingLeft();
    }

    [Fact]
    public async Task TheTransportFilesAreModeRestricted()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // Windows has no file modes
        }

        await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        const UnixFileMode Run = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        Assert.Equal(Run, File.GetUnixFileMode(Transports));
        Assert.Equal(Run, File.GetUnixFileMode(Path.Combine(Transports, Lyrebird)));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(Transports, TorTransports.ConfigName)));
    }

    [Fact]
    public async Task TheCheckBeforeAStartGivesTheExecutePermissionBack()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        string[] files = Directory.GetFiles(_root, "*", SearchOption.AllDirectories);
        var asInstalled = new Dictionary<string, UnixFileMode>();
        foreach (string file in files)
        {
            asInstalled[file] = File.GetUnixFileMode(file);
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        TorInstaller.EnsureMatchesManifest(installed.Path);
        foreach ((string file, UnixFileMode mode) in asInstalled)
        {
            Assert.True(mode == File.GetUnixFileMode(file), $"{Path.GetFileName(file)} is {File.GetUnixFileMode(file)}, not {mode}");
        }
    }

    [Fact]
    public async Task AChangeInTheTransportsStopsTheStart()
    {
        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        string lyrebird = Path.Combine(Transports, Lyrebird);
        string config = Path.Combine(Transports, TorTransports.ConfigName);

        void Refused(string what)
        {
            Assert.Null(TorInstaller.FindInstalledVerified(_root));
            Assert.Null(TorInstaller.TransportsFor(installed.Path));
            var ex = Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
            Assert.True(ex.Message.Contains("no longer matches", StringComparison.Ordinal), what + ": " + ex.Message);
        }

        void Accepted()
        {
            TorInstaller.EnsureMatchesManifest(installed.Path);
            Assert.NotNull(TorInstaller.TransportsFor(installed.Path));
        }

        foreach (string file in new[] { lyrebird, config })
        {
            byte[] original = File.ReadAllBytes(file);
            byte[] changed = (byte[])original.Clone();
            changed[^2] ^= 1;
            File.WriteAllBytes(file, changed);
            Refused("a byte of " + Path.GetFileName(file));
            File.WriteAllBytes(file, original);
            Accepted();
        }

        string third = Path.Combine(Transports, "conjure-client");
        File.WriteAllBytes(third, "pt"u8.ToArray());
        Refused("a third file");
        File.Delete(third);

        string nested = Directory.CreateDirectory(Path.Combine(Transports, "more")).FullName;
        Refused("a nested folder");
        Directory.Delete(nested);

        File.Delete(config);
        Refused("a missing config");
        await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default); // the reinstall puts it back
        Accepted();
    }

    [Fact]
    public async Task AFolderReplacedByALinkIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // a link needs rights a test does not have there
        }

        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        string elsewhere = Path.Combine(_root, "elsewhere");
        Directory.Move(Transports, elsewhere);
        Directory.CreateSymbolicLink(Transports, elsewhere);
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));
        Assert.Null(TorInstaller.TransportsFor(installed.Path));

        Directory.Delete(Transports);
        Directory.Move(elsewhere, Transports);
        string lyrebird = Path.Combine(Transports, Lyrebird);
        string real = Path.Combine(_root, "real-lyrebird");
        File.Move(lyrebird, real);
        File.CreateSymbolicLink(lyrebird, real);
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path));

        // A link holds the same bytes, yet the reinstall does not take it for the same release, and replaces it.
        await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        Assert.False((File.GetAttributes(lyrebird) & FileAttributes.ReparsePoint) != 0);
        TorInstaller.EnsureMatchesManifest(installed.Path);
    }

    [Fact]
    public async Task AnInstallWithoutTransportsKeepsWorkingAndRefusesTheFolder()
    {
        // The bundle of the older tests has lyrebird but no pt_config.json, so it installs as an earlier version did.
        InstalledTor old = await Installer(Serve(Bundle())).InstallAsync(null, default);
        string dir = Path.GetDirectoryName(old.Path)!;
        Assert.False(Directory.Exists(Transports));
        Assert.DoesNotContain("transports", File.ReadAllText(Path.Combine(dir, "install.json")), StringComparison.Ordinal);
        TorInstaller.EnsureMatchesManifest(old.Path);
        Assert.False(TorInstaller.RecordsTransports(old.Path));
        Assert.Null(TorInstaller.TransportsFor(old.Path));
        string record = File.ReadAllText(Path.Combine(dir, "install.json"));
        File.WriteAllText(Path.Combine(dir, "install.json"), "{\"transports\":{\"" + TorTransports.ConfigName + "\":\"\\ud800\"}}"); // no valid Unicode
        Assert.False(TorInstaller.RecordsTransports(old.Path));
        File.WriteAllText(Path.Combine(dir, "install.json"), record);

        // A transports folder that install.json does not record is never verified, so it fails the check.
        Directory.CreateDirectory(Transports);
        File.WriteAllBytes(Path.Combine(Transports, Lyrebird), LyrebirdBytes);
        File.WriteAllText(Path.Combine(Transports, TorTransports.ConfigName), RealPtConfig.Linux);
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(old.Path));
        Assert.Null(TorInstaller.TransportsFor(old.Path));
        Directory.Delete(Transports, recursive: true);

        // The same release again, now with the transports, replaces it.
        InstalledTor again = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        Assert.Equal(old.Path, again.Path);
        Assert.True(TorInstaller.RecordsTransports(again.Path));
        Assert.NotNull(TorInstaller.TransportsFor(again.Path));
    }

    /// <summary>The choices a screen shows come from the recorded pt_config.json without hashing tor and lyrebird again;
    /// a changed pt_config.json still shows nothing, and a changed lyrebird is left to the check every launch runs.</summary>
    [Fact]
    public async Task TheShownTransportsCheckTheConfigButNotTheBinaries()
    {
        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        TorTransportSet full = Assert.IsType<TorTransportSet>(TorInstaller.TransportsFor(installed.Path));
        TorTransportSet shown = Assert.IsType<TorTransportSet>(TorInstaller.TransportsShownFor(installed.Path));
        Assert.Equal(full.Available.Order(), shown.Available.Order());
        Assert.Equal(full.BuiltIn.Keys.Order(), shown.BuiltIn.Keys.Order());

        string lyrebird = Path.Combine(Transports, Lyrebird);
        File.AppendAllText(lyrebird, "\n# changed\n");
        Assert.Null(TorInstaller.TransportsFor(installed.Path));
        Assert.NotNull(TorInstaller.TransportsShownFor(installed.Path));
        Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(installed.Path)); // what a launch runs

        File.AppendAllText(Path.Combine(Transports, TorTransports.ConfigName), " ");
        Assert.Null(TorInstaller.TransportsShownFor(installed.Path));
        File.Delete(lyrebird);
        Assert.Null(TorInstaller.TransportsShownFor(installed.Path));
    }

    /// <summary>Replacing an install without transports never deletes it in place: a replace that fails after the old
    /// install was set aside puts it back whole, so the Tor that runs from it still starts and verifies.</summary>
    [Fact]
    public async Task AReplaceThatFailsLeavesTheEarlierInstallWhole()
    {
        InstalledTor old = await Installer(Serve(Bundle())).InstallAsync(null, default);
        string manifest = File.ReadAllText(Path.Combine(Path.GetDirectoryName(old.Path)!, "install.json"));

        TorInstaller.BeforeMoveIntoPlaceForTesting.Value = () => throw new IOException("in use");
        try
        {
            TorInstallException ex = await Assert.ThrowsAsync<TorInstallException>(
                () => BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default));
            Assert.Contains("Stop Tor in Settings", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            TorInstaller.BeforeMoveIntoPlaceForTesting.Value = null;
        }

        Assert.True(File.Exists(old.Path));
        Assert.Equal(manifest, File.ReadAllText(Path.Combine(Path.GetDirectoryName(old.Path)!, "install.json")));
        TorInstaller.EnsureMatchesManifest(old.Path);
        Assert.False(TorInstaller.RecordsTransports(old.Path));
        Assert.Empty(Directory.EnumerateDirectories(_root, ".staging-*"));

        // Once Tor is stopped, the same install goes through.
        InstalledTor again = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        Assert.True(TorInstaller.RecordsTransports(again.Path));
    }

    [Fact]
    public async Task TheSameReleaseWithItsTransportsIsLeftInPlace()
    {
        await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        string lyrebird = Path.Combine(Transports, Lyrebird);
        DateTime written = File.GetLastWriteTimeUtc(lyrebird);
        File.SetLastWriteTimeUtc(lyrebird, written.AddHours(-1)); // a mark the reinstall would not carry over

        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle())).InstallAsync(null, default);
        Assert.Equal(written.AddHours(-1), File.GetLastWriteTimeUtc(lyrebird));
        TorInstaller.EnsureMatchesManifest(installed.Path);
    }

    [Fact]
    public async Task ALyrebirdThatDoesNotRunInstallsNothing()
    {
        TorInstaller failing = BridgeInstaller(Serve(BridgeBundle()), transportProbe: (_, _) => throw new InvalidOperationException("exec format error"));
        var ex = await Assert.ThrowsAsync<TorInstallException>(() => failing.InstallAsync(null, default));
        Assert.StartsWith("The downloaded lyrebird did not run on this system: exec format error", ex.Message, StringComparison.Ordinal);
        AssertNothingInstalled();

        TorInstaller wrong = BridgeInstaller(Serve(BridgeBundle()), transportProbe: (_, _) => Task.FromResult("obfs4proxy 0.0.14"));
        ex = await Assert.ThrowsAsync<TorInstallException>(() => wrong.InstallAsync(null, default));
        Assert.StartsWith("The downloaded lyrebird did not run on this system", ex.Message, StringComparison.Ordinal);
        AssertNothingInstalled();
    }

    [Fact]
    public async Task OnlyOneOfTheTwoInstallsNeither()
    {
        InstalledTor installed = await BridgeInstaller(Serve(BridgeBundle(config: false))).InstallAsync(null, default);
        Assert.False(Directory.Exists(Transports));
        Assert.False(TorInstaller.RecordsTransports(installed.Path));
        TorInstaller.EnsureMatchesManifest(installed.Path);
    }

    // Helpers.

    private static string Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private TorInstaller BridgeInstaller(FakeServer server, List<string>? probed = null, Func<string, CancellationToken, Task<string>>? transportProbe = null) =>
        new(_root, proxyAddress: null)
        {
            UpdateChannel = new Uri(Channel),
            Distribution = new Uri(Dist),
            TrustedKeysForTesting = [_signer.Key],
            HandlerForTesting = () => server,
            PlatformForTesting = Platform,
            ProbeBinary = (_, _) => Task.FromResult("Tor version 9.9.9.99."),
            ProbeTransport = transportProbe ?? ((path, _) =>
            {
                probed?.Add(path);
                return Task.FromResult("lyrebird 0.10.0");
            }),
        };

    /// <summary>Builds a .tar.gz in the layout of the 16.0.4 Expert Bundle, transports included, with entries the installer
    /// must leave out and names that try to leave the transports folder.</summary>
    private static byte[] BridgeBundle(bool config = true)
    {
        using var tar = new MemoryStream();
        using (var writer = new TarWriter(tar, TarEntryFormat.Gnu, leaveOpen: true))
        {
            void File(string name, byte[] content) =>
                writer.WriteEntry(new GnuTarEntry(TarEntryType.RegularFile, name) { DataStream = new MemoryStream(content) });

            File("data/geoip", "geoip v4"u8.ToArray());
            File("data/geoip6", "geoip v6"u8.ToArray());
            File("data/torrc-defaults", "ClientTransportPlugin obfs4 exec ./TorBrowser/Tor/PluggableTransports/lyrebird"u8.ToArray());
            File("docs/lyrebird.txt", "license"u8.ToArray());
            File("tor/" + TorInstaller.TorFileName, TorBytes);
            File("tor/libevent-2.1.so.7", "lib"u8.ToArray());
            writer.WriteEntry(new GnuTarEntry(TarEntryType.Directory, "tor/pluggable_transports/"));
            File("tor/pluggable_transports/README.CONJURE.md", "readme"u8.ToArray());
            File("tor/pluggable_transports/conjure-client", "conjure"u8.ToArray());
            File("tor/pluggable_transports/" + TorTransports.LyrebirdFileName, LyrebirdBytes);
            if (config)
            {
                File("tor/pluggable_transports/pt_config.json", Encoding.UTF8.GetBytes(RealPtConfig.Linux));
            }

            File("tor/pluggable_transports/../x", "out of the folder"u8.ToArray());
            File("tor/pluggable_transports/sub/" + TorTransports.LyrebirdFileName, "nested"u8.ToArray());
            File("./tor/pluggable_transports/../../x", "out of the folder"u8.ToArray());
            File("pluggable_transports/" + TorTransports.LyrebirdFileName, "outside tor/"u8.ToArray());
            File("debug/tor", "debug build"u8.ToArray());
        }

        using var gz = new MemoryStream();
        using (var compressor = new GZipStream(gz, CompressionLevel.Fastest, leaveOpen: true))
        {
            compressor.Write(tar.ToArray());
        }

        return gz.ToArray();
    }
}
