using System.Text.Json;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>
/// Checks, as for monero-wallet-rpc, that a replayed older checksum list with a valid signature is refused, and that
/// install.json records the hashes taken before tor ran.
/// </summary>
public sealed partial class TorInstallerTests
{
    [Fact]
    public async Task AReplayedOlderSignedChecksumListIsRefused()
    {
        uint now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        uint monthAgo = now - (30 * 86_400);

        await Installer(Serve(Bundle(), signedUnix: now - 86_400)).InstallAsync(null, default);
        Assert.True(File.Exists(Path.Combine(_root, VerifiedReleaseRecord.FileName)));

        // The same release with a checksum list signed a month ago.
        FakeServer replay = Serve(Bundle(), signedUnix: monthAgo);
        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(replay).InstallAsync(null, default));
        Assert.Contains("replay", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was installed", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(replay.Requests, r => r.EndsWith(".tar.gz", StringComparison.Ordinal));

        // With the install gone, a channel naming an older release is refused before its list is even fetched.
        Directory.Delete(Path.Combine(_root, "v" + Version), recursive: true);
        FakeServer older = Serve(Bundle(), version: "15.0.20", signedUnix: monthAgo);
        ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(older).InstallAsync(null, default));
        Assert.Contains("replay", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(older.Requests, r => r.Contains("sha256sums", StringComparison.Ordinal));
        AssertNothingInstalled();

        // A newer signature is accepted.
        await Installer(Serve(Bundle(), signedUnix: now)).InstallAsync(null, default);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(now), VerifiedReleaseRecord.Read(_root)!.Value.SignedAt);
    }

    /// <summary>A library beside tor is changed while tor runs. The hashes were taken before the run, so the install
    /// is refused instead of recording the changed library.</summary>
    [Fact]
    public async Task AFileChangedDuringTheTrialRunIsNotInstalled()
    {
        TorInstaller installer = Installer(Serve(Bundle()), probe: (path, _) =>
        {
            File.WriteAllBytes(Path.Combine(Path.GetDirectoryName(path)!, "libevent-2.1.so.7"), "planted"u8.ToArray());
            return Task.FromResult("Tor version 9.9.9.99.");
        });

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => installer.InstallAsync(null, default));

        Assert.Contains("changed after it was checked", ex.Message, StringComparison.Ordinal);
        AssertNothingInstalled();
    }

    /// <summary>On Windows tor itself cannot be overwritten while it is held for the trial run, and install.json records
    /// the bytes that ran.</summary>
    [Fact]
    public async Task TorIsHeldOpenDuringTheTrialRunOnWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the share mode is not enforced there; the test above covers the check after the move
        }

        bool refused = false;
        TorInstaller installer = Installer(Serve(Bundle()), probe: (path, _) =>
        {
            try
            {
                File.WriteAllBytes(path, "swapped"u8.ToArray());
            }
            catch (IOException)
            {
                refused = true;
            }

            return Task.FromResult("Tor version 9.9.9.99.");
        });

        InstalledTor installed = await installer.InstallAsync(null, default);

        Assert.True(refused);
        Assert.Equal(TorBytes, File.ReadAllBytes(installed.Path));
        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(installed.Path)!, "install.json")));
        Assert.Equal(
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(TorBytes)).ToLowerInvariant(),
            manifest.RootElement.GetProperty("torSha256").GetString());
    }

    [Theory]
    [InlineData("{not-json")]
    [InlineData("""{"version":5,"signedUtc":"2026-01-01T00:00:00Z"}""")]        // parses, but the version is a number
    [InlineData("""{"version":"not a version","signedUtc":"2026-01-01T00:00:00Z"}""")]
    [InlineData("""{"version":"15.0.1","signedUtc":17}""")]                      // a time of the wrong type
    [InlineData("""{"version":"15.0.1","signedUtc":"yesterday-ish"}""")]
    [InlineData("""["15.0.1"]""")]
    public async Task AnUnreadableReleaseRecordFailsClosed(string record)
    {
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, VerifiedReleaseRecord.FileName);
        File.WriteAllText(path, record);
        FakeServer server = Serve(Bundle());

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(server).InstallAsync(null, default));

        Assert.Contains("could not be read", ex.Message, StringComparison.Ordinal);
        Assert.Contains(path, ex.Message, StringComparison.Ordinal); // the file to delete is named
        Assert.DoesNotContain(server.Requests, r => r.EndsWith(".tar.gz", StringComparison.Ordinal));
        AssertNothingInstalled();
        Assert.Equal(record, File.ReadAllText(path)); // left for the user to look at
    }

    [Fact]
    public async Task ARecordSignedInTheFutureNamesTheFileToDelete()
    {
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, VerifiedReleaseRecord.FileName);
        VerifiedReleaseRecord.Raise(_root, new Version(Version), DateTimeOffset.UtcNow.AddYears(5));

        var ex = await Assert.ThrowsAsync<TorInstallException>(() => Installer(Serve(Bundle())).InstallAsync(null, default));

        Assert.Contains("in the future", ex.Message, StringComparison.Ordinal);
        Assert.Contains(path, ex.Message, StringComparison.Ordinal);
        Assert.Contains("Delete that file", ex.Message, StringComparison.Ordinal);
        AssertNothingInstalled();
    }

    [UnixPermissionsFact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void RaiseOnAReadOnlyFolderFailsAndWritesNothing()
    {
        // The install folder is made owner-only on the way (EnsureDirectory narrows a folder it owns), so the folder that
        // cannot be written is the one above it, where the install folder does not exist yet.
        Directory.CreateDirectory(_root);
        string installRoot = Path.Combine(_root, "tor");
        File.SetUnixFileMode(_root, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            Exception? ex = Record.Exception(() => VerifiedReleaseRecord.Raise(installRoot, new Version(15, 0, 2), DateTimeOffset.UtcNow));
            Assert.True(ex is IOException or UnauthorizedAccessException, ex?.ToString() ?? "no exception");
        }
        finally
        {
            File.SetUnixFileMode(_root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.False(Directory.Exists(installRoot));
        Assert.Null(VerifiedReleaseRecord.Read(installRoot));
    }
}

/// <summary>A fact reported as skipped where folder permissions do not stop a write: Windows (a read-only attribute on a
/// folder is ignored) and an account that is root.</summary>
internal sealed class UnixPermissionsFactAttribute : FactAttribute
{
    public UnixPermissionsFactAttribute()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip = "Windows does not apply a folder's read-only attribute to the files in it, so this runs on Linux and macOS.";
        }
        else if (Environment.UserName == "root" || geteuid() == 0)
        {
            Skip = "root writes into a read-only folder, so this runs under a normal account only.";
        }
    }

    [System.Runtime.InteropServices.DllImport("libc")]
    private static extern uint geteuid();
}
