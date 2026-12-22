using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xrypt.Engine.Provisioning;
using Xunit;

namespace Xrypt.Engine.Tests.Provisioning;

/// <summary>
/// Checks the record of the newest verified release list (a replayed older list, validly signed, is refused) and that
/// install.json records the hash taken right before the trial run, not one taken after it.
/// </summary>
public sealed partial class WalletRpcInstallerTests
{
    private const string OlderVersion = "0.18.9.8";

    [Fact]
    public async Task AReplayedOlderSignedListIsRefused()
    {
        uint now = (uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        uint monthAgo = now - (30 * 86_400);
        string fileName = $"monero-linux-x64-v{Version}.tar.bz2";
        byte[] archive = TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes);

        // The current list, signed yesterday, installs and is recorded.
        await Installer(Serve("linux-x64", fileName, archive, signedUnix: now - 86_400), "linux-x64").InstallAsync(null, default);
        Assert.True(File.Exists(Path.Combine(_root, VerifiedReleaseRecord.FileName)));

        // The same release in a list signed a month ago: valid on its own, older than what was seen.
        FakeServer replay = Serve("linux-x64", fileName, archive, signedUnix: monthAgo);
        var ex = await Assert.ThrowsAsync<WalletRpcInstallException>(() => Installer(replay, "linux-x64").InstallAsync(null, default));
        Assert.Contains("replay", ex.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was installed", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(replay.Requests, r => r.EndsWith(".tar.bz2", StringComparison.Ordinal));

        // With the newer install gone, an older release in an older signed list is still refused by the record.
        Directory.Delete(Path.Combine(_root, "v" + Version), recursive: true);
        string oldFile = $"monero-linux-x64-v{OlderVersion}.tar.bz2";
        byte[] oldArchive = TarBz2($"monero-x86_64-linux-gnu-v{OlderVersion}/monero-wallet-rpc", RpcBytes);
        FakeServer older = Serve("linux-x64", oldFile, oldArchive, signedUnix: monthAgo);
        ex = await Assert.ThrowsAsync<WalletRpcInstallException>(() => Installer(older, "linux-x64").InstallAsync(null, default));
        Assert.Contains("replay", ex.Message, StringComparison.Ordinal);
        Assert.Contains(OlderVersion, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(older.Requests, r => r.EndsWith(".tar.bz2", StringComparison.Ordinal));
        AssertNothingInstalled();

        // A list signed later than the record is accepted and raises it.
        await Installer(Serve("linux-x64", fileName, archive, signedUnix: now), "linux-x64").InstallAsync(null, default);
        (System.Version recorded, DateTimeOffset signedAt) = VerifiedReleaseRecord.Read(_root)!.Value;
        Assert.Equal(System.Version.Parse(Version), recorded);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(now), signedAt);
    }

    [Theory]
    [InlineData("{not-json")]
    [InlineData("""{"version":"\ud800","signedUtc":"2026-01-01"}""")] // text that is no valid Unicode
    public async Task AnUnreadableReleaseRecordFailsClosed(string record)
    {
        Directory.CreateDirectory(_root);
        File.WriteAllText(Path.Combine(_root, VerifiedReleaseRecord.FileName), record);
        string fileName = $"monero-linux-x64-v{Version}.tar.bz2";
        FakeServer server = Serve("linux-x64", fileName, TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes));

        var ex = await Assert.ThrowsAsync<WalletRpcInstallException>(() => Installer(server, "linux-x64").InstallAsync(null, default));

        Assert.Contains("could not be read", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(server.Requests, r => r.EndsWith(".tar.bz2", StringComparison.Ordinal));
        AssertNothingInstalled();
    }

    /// <summary>
    /// The trial run tries to swap the staged binary, in place and by renaming another file over it. On Windows the handle
    /// held from the hash through the run refuses both, and the install records the bytes that ran. On Linux and macOS the
    /// swap succeeds, and the install is refused because the file that arrives no longer matches the hash taken before
    /// the run. Either way install.json never vouches for the swapped bytes.
    /// </summary>
    [Fact]
    public async Task TheRecordedHashIsTheOneTakenRightBeforeTheTrialRun()
    {
        byte[] swappedBytes = Encoding.ASCII.GetBytes("#!/bin/sh\necho 'swapped'\n");
        string fileName = $"monero-linux-x64-v{Version}.tar.bz2";
        FakeServer server = Serve("linux-x64", fileName, TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes));
        bool writeRefused = false, renameRefused = false;
        WalletRpcInstaller installer = Installer(server, "linux-x64", probe: (path, _) =>
        {
            try
            {
                File.WriteAllBytes(path, swappedBytes);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                writeRefused = true;
            }

            string other = path + ".other";
            File.WriteAllBytes(other, swappedBytes);
            try
            {
                File.Move(other, path, overwrite: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                renameRefused = true;
                File.Delete(other);
            }

            return Task.FromResult($"Monero 'Fluorine Fermi' (v{Version}-release)");
        });

        if (OperatingSystem.IsWindows())
        {
            InstalledWalletRpc installed = await installer.InstallAsync(null, default);
            Assert.True(writeRefused);
            Assert.True(renameRefused);
            Assert.Equal(RpcBytes, File.ReadAllBytes(installed.Path));
            using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(installed.Path)!, "install.json")));
            Assert.Equal(Convert.ToHexString(SHA256.HashData(RpcBytes)).ToLowerInvariant(), manifest.RootElement.GetProperty("binarySha256").GetString());
        }
        else
        {
            var ex = await Assert.ThrowsAsync<WalletRpcInstallException>(() => installer.InstallAsync(null, default));
            Assert.Contains("changed after it was checked", ex.Message, StringComparison.Ordinal);
            AssertNothingInstalled();
        }
    }

    /// <summary>
    /// Pins the accepted decision on revocation (SPEC-1.0.9 A8): the download handler, which the Tor installer uses
    /// too, checks no revocation and fetches nothing outside the route, so a revoked but unexpired TLS certificate is
    /// accepted. What is installed is still decided by the signed list: an archive swapped by whoever answers the TLS
    /// connection is downloaded, then refused by the signed checksum, and nothing is installed.
    /// </summary>
    [Fact]
    public async Task WithoutRevocationChecksTheSignedChecksumStillDecidesAfterTheDownload()
    {
        using (SocketsHttpHandler handler = WalletRpcInstaller.CreateHandler(null))
        {
            X509ChainPolicy policy = handler.SslOptions.CertificateChainPolicy!;
            Assert.Equal(X509RevocationMode.NoCheck, policy.RevocationMode);
            Assert.True(policy.DisableCertificateDownloads);
        }

        string fileName = $"monero-linux-x64-v{Version}.tar.bz2";
        byte[] genuine = TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", RpcBytes);
        byte[] swapped = TarBz2($"monero-x86_64-linux-gnu-v{Version}/monero-wallet-rpc", Encoding.ASCII.GetBytes("swapped in transit"));
        FakeServer server = Serve("linux-x64", fileName, genuine, serveInstead: swapped);
        var stages = new List<InstallStage>();

        var ex = await Assert.ThrowsAsync<WalletRpcInstallException>(
            () => Installer(server, "linux-x64").InstallAsync(new SyncProgress(p => stages.Add(p.Stage)), default));

        Assert.Contains(server.Requests, r => r.EndsWith(".tar.bz2", StringComparison.Ordinal)); // the download happened
        Assert.Contains(InstallStage.CheckingChecksum, stages);                                   // and was checked after it
        Assert.DoesNotContain(InstallStage.Extracting, stages);
        Assert.Contains("does not match the checksum Monero signed", ex.Message, StringComparison.Ordinal);
        AssertNothingInstalled();
    }

    /// <summary>Checks that a program still starts on Windows while the installer holds it open with read sharing only,
    /// as it does from the hash through the trial run.</summary>
    [Fact]
    public async Task AProgramStartsWhileItIsHeldForTheRun()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the share mode is not enforced there
        }

        string program = Path.Combine(Directory.CreateDirectory(_root).FullName, "where.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), program);
        using FileStream held = WalletRpcInstaller.HoldForRun(program);
        Assert.Throws<IOException>(() => new FileStream(program, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite));
        Assert.ThrowsAny<Exception>(() => File.Delete(program));

        var psi = new System.Diagnostics.ProcessStartInfo(program, "/?") { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
        using System.Diagnostics.Process child = System.Diagnostics.Process.Start(psi)!;
        await child.StandardOutput.ReadToEndAsync();
        await child.WaitForExitAsync();
        Assert.Equal(0, child.ExitCode);
    }
}
