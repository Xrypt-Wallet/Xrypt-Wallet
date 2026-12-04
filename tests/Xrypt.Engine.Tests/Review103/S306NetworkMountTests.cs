using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review103;

/// <summary>S3-06: a secure-wallet folder on a network file system is refused outside Windows too (the mount that holds
/// it is read), and the write checks again.</summary>
public class S306NetworkMountTests
{
    [Fact]
    public void LocalFolderIsAccepted()
    {
        string dir = Directory.CreateTempSubdirectory("xrt-s306-").FullName;
        try
        {
            Assert.False(KeptWalletFiles.IsOnNetworkMount(dir));
            Assert.Null(KeptWalletFiles.FolderProblem(dir, []));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void FolderOnANetworkMountIsRefused()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // mapped drives are covered by the drive type, which needs a share to test
        }

        // A mount point the system already has (WSL's 9p mounts, for example), outside /mnt, which holds user files.
        DriveInfo? network = DriveInfo.GetDrives().FirstOrDefault(d =>
            d.DriveType == DriveType.Network && !d.Name.StartsWith("/mnt", StringComparison.Ordinal) && Directory.Exists(d.Name));
        if (network is null)
        {
            return; // no network mount on this machine
        }

        Assert.True(KeptWalletFiles.IsOnNetworkMount(network.Name));
        Assert.Equal(KeptWalletFiles.NotLocalText, KeptWalletFiles.FolderProblem(network.Name, []));
    }

    [Fact]
    public void LongPrefixFolderIsReadAsItsDrivePath()
    {
        Assert.Equal(@"C:\Wallets\x", KeptWalletFiles.WithoutLongPrefix(@"\\?\C:\Wallets\x"));
        Assert.Equal(@"\\?\UNC\server\share", KeptWalletFiles.WithoutLongPrefix(@"\\?\UNC\server\share"));
        Assert.False(KeptWalletFiles.IsNetworkPath(@"\\?\C:\Wallets\x"));

        // A folder typed in the long form is not a network drive, and asking does not throw (on Windows the drive root
        // of the long form is refused by DriveInfo, which made every write of such a wallet fail).
        string dir = Directory.CreateTempSubdirectory("xrt-s306-").FullName;
        try
        {
            string typed = OperatingSystem.IsWindows() ? @"\\?\" + dir : dir;
            Assert.False(KeptWalletFiles.IsOnNetworkMount(typed));
            Assert.False(KeptWalletFiles.IsOnNetworkMount(@"\\?\C:\Wallets\x"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void WriteRefusesANetworkPath()
    {
        using var files = new WalletFiles([1], [2], string.Empty);
        Assert.Throws<NotLocalFolderException>(() => KeptWalletFiles.Write("//server/share", "wallet", files));
        Assert.Equal("the folder is now on a network share", KeptWalletFiles.WriteFailureText(new NotLocalFolderException()));
    }
}
