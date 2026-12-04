using System.Security.Cryptography;
using Xrypt.Engine.Provisioning;
using Xrypt.Engine.Rpc;
using Xrypt.Engine.Tests.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>Covers the in-app installers: a program in the install folder without its install.json is refused rather
/// than pinned (OH3-03), a staged download is location-checked before it runs (OH3-05), the Tor version from the
/// unsigned channel answer is plain ASCII digits (OH3-08), and staging folders a crash left are removed (OH3-10).</summary>
[Collection(PinPolicyCollection.Name)]
public sealed class OH303InstallerTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrtoh303_").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static string Sha(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    [Fact]
    public void AManagedProgramWithoutItsManifestIsRefusedNotPinned()
    {
        string rpcRoot = Path.Combine(_dir, "monero-cli");
        string torRoot = Path.Combine(_dir, "tor");
        WalletRpcInstaller.RegisterManagedRoot(rpcRoot);
        TorInstaller.RegisterManagedRoot(torRoot);
        string rpc = Path.Combine(Directory.CreateDirectory(Path.Combine(rpcRoot, "v0.18.9.9")).FullName, ExecutableLocator.WalletRpcFileName);
        string tor = Path.Combine(Directory.CreateDirectory(Path.Combine(torRoot, "v15.0.1")).FullName, TorInstaller.TorFileName);
        File.WriteAllText(rpc, "replaced after install.json was deleted");
        File.WriteAllText(tor, "replaced after install.json was deleted");

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            // The host pins a path in use on first use, so a pin that matches whatever is there now stands in for it.
            ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = path => Sha(path), RequireSafeLocation = false };
            var ex = Assert.Throws<InvalidOperationException>(() => WalletRpcInstaller.EnsureMatchesManifest(rpc));
            Assert.Contains("Reinstall it from Settings", ex.Message);
            ex = Assert.Throws<InvalidOperationException>(() => TorInstaller.EnsureMatchesManifest(tor));
            Assert.Contains("Reinstall Tor from Settings", ex.Message);

            // The probe of a staged download, which has no manifest yet, is not refused for that.
            WalletRpcInstaller.EnsureMatchesManifest(rpc, checkOwnCopy: false);
            TorInstaller.EnsureMatchesManifest(tor, checkOwnCopy: false);
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public void AStagedDownloadIsLocationCheckedBeforeItRuns()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // A data folder under a folder every account can rename things in.
        string open = Directory.CreateDirectory(Path.Combine(_dir, "open")).FullName;
        File.SetUnixFileMode(open, (UnixFileMode)0b111_111_111);
        string staging = Directory.CreateDirectory(Path.Combine(open, "data", ".staging-0a")).FullName;
        File.SetUnixFileMode(Path.Combine(open, "data"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.SetUnixFileMode(staging, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string staged = Path.Combine(staging, "monero-wallet-rpc");
        File.WriteAllText(staged, "x");

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = null; // the default checks
            Assert.Contains(open, WalletRpcInstaller.StagedLocationReason(staged));
            ReleaseVerifier.Policy = new BinaryTrustPolicy { PinnedHash = _ => null, RequireSafeLocation = false };
            Assert.Null(WalletRpcInstaller.StagedLocationReason(staged));
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public void TheTorVersionIsPlainAsciiDigits()
    {
        Assert.True(TorReleaseList.IsPlainVersion("15.0.24"));
        Assert.False(TorReleaseList.IsPlainVersion("15.0.24\n"));
        Assert.False(TorReleaseList.IsPlainVersion("\u0661\u0665.\u0660")); // Arabic-Indic digits
        Assert.False(TorReleaseList.IsPlainVersion("15.0.24/.."));
    }

    [Fact]
    public void StagingFoldersACrashLeftAreRemoved()
    {
        string root = Directory.CreateDirectory(Path.Combine(_dir, "root")).FullName;
        string old = Directory.CreateDirectory(Path.Combine(root, ".staging-0123456789ab")).FullName;
        File.WriteAllText(Path.Combine(old, "monero-linux-x64-v0.18.9.9.tar.bz2"), "archive");
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-2));
        string running = Directory.CreateDirectory(Path.Combine(root, ".staging-ba9876543210")).FullName;
        string version = Directory.CreateDirectory(Path.Combine(root, "v0.18.9.9")).FullName;

        WalletRpcInstaller.RemoveLeftoverStaging(root);

        Assert.False(Directory.Exists(old));
        Assert.True(Directory.Exists(running)); // may belong to an install still under way
        Assert.True(Directory.Exists(version));
    }
}
