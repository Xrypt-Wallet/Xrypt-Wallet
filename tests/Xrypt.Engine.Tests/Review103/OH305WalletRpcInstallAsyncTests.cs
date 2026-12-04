using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>Review 103, OH3-05 and OH3-10, through InstallAsync itself: a staged download in a location other accounts
/// can change is never run, and a staging folder a crashed install left is removed by the next install.</summary>
public sealed partial class WalletRpcInstallerTests
{
    private WalletRpcInstaller InstallerAt(string root, FakeServer server, string platform, Func<string, CancellationToken, Task<string>> probe) =>
        new(root, proxyAddress: null)
        {
            HashListUrl = new Uri("https://example.test/downloads/hashes.txt"),
            DownloadBase = new Uri("https://dl.example.test/cli/"),
            TrustedKeysForTesting = [_signer.Key],
            HandlerForTesting = () => server,
            PlatformForTesting = platform,
            ProbeBinary = probe,
        };

    [Fact]
    public async Task InstallAsyncDoesNotRunADownloadStagedWhereOthersCanChangeIt()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        // The install folder lies below a folder every account can write, so another account could rename the
        // staging folder between the hash and the run.
        string open = Directory.CreateDirectory(Path.Combine(_root, "open")).FullName;
        File.SetUnixFileMode(open, (UnixFileMode)0b111_111_111);
        string root = Path.Combine(open, "monero-cli");
        byte[] archive = TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes);
        bool probed = false;

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = null; // the default rule: the location is checked
            var ex = await Assert.ThrowsAsync<WalletRpcInstallException>(() => InstallerAt(root, Serve("linux-x64", $"monero-linux-x64-v{Version}.tar.bz2", archive), "linux-x64",
                (_, _) => { probed = true; return Task.FromResult($"Monero 'Fluorine Fermi' (v{Version}-release)"); }).InstallAsync(null, default));
            Assert.Contains("not run", ex.Message, StringComparison.Ordinal);
            Assert.False(probed);
            Assert.False(Directory.Exists(Path.Combine(root, "v" + Version)));
        }
        finally
        {
            ReleaseVerifier.Policy = before;
        }
    }

    [Fact]
    public async Task InstallAsyncRemovesAStagingFolderACrashLeft()
    {
        string old = Directory.CreateDirectory(Path.Combine(_root, ".staging-0123456789ab")).FullName;
        File.WriteAllText(Path.Combine(old, $"monero-linux-x64-v{Version}.tar.bz2"), "left by a crash");
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-2));

        byte[] archive = TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes);
        await Installer(Serve("linux-x64", $"monero-linux-x64-v{Version}.tar.bz2", archive), "linux-x64").InstallAsync(null, default);

        Assert.False(Directory.Exists(old));
        Assert.Empty(Directory.EnumerateDirectories(_root, ".staging-*"));
    }
}
