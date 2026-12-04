using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Tor;

/// <summary>Review 103, OH3-05 and OH3-10, through InstallAsync itself: a staged tor in a location other accounts can
/// change is never run, and a staging folder a crashed install left is removed by the next install.</summary>
public sealed partial class TorInstallerTests
{
    private TorInstaller InstallerAt(string root, FakeServer server, Func<string, CancellationToken, Task<string>> probe) =>
        new(root, proxyAddress: null)
        {
            UpdateChannel = new Uri(Channel),
            Distribution = new Uri(Dist),
            TrustedKeysForTesting = [_signer.Key],
            HandlerForTesting = () => server,
            PlatformForTesting = Platform,
            ProbeBinary = probe,
        };

    [Fact]
    public async Task InstallAsyncDoesNotRunATorStagedWhereOthersCanChangeIt()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        string open = Directory.CreateDirectory(Path.Combine(_root, "open")).FullName;
        File.SetUnixFileMode(open, (UnixFileMode)0b111_111_111);
        string root = Path.Combine(open, "tor");
        bool probed = false;

        BinaryTrustPolicy? before = ReleaseVerifier.Policy;
        try
        {
            ReleaseVerifier.Policy = null; // the default rule: the location is checked
            var ex = await Assert.ThrowsAsync<TorInstallException>(() => InstallerAt(root, Serve(Bundle()),
                (_, _) => { probed = true; return Task.FromResult("Tor version 9.9.9.99."); }).InstallAsync(null, default));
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
        File.WriteAllText(Path.Combine(old, "tor-expert-bundle.tar.gz"), "left by a crash");
        Directory.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddHours(-2));

        await Installer(Serve(Bundle())).InstallAsync(null, default);

        Assert.False(Directory.Exists(old));
        Assert.Empty(Directory.EnumerateDirectories(_root, ".staging-*"));
    }
}
