using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>AntiGravity D2: on Windows the network check of a secure wallet's folder read the drive of the path as typed,
/// so a local folder that is a symbolic link to a share passed the check at the choice and at the write. The folder is
/// now judged where it leads.</summary>
public class AGD2KeptFolderLinkTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-agd2-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void ALinkToAShareIsANetworkFolder()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // elsewhere the mount of the resolved path was already read (S306)
        }

        string link = Path.Combine(_dir, "wallets");
        try
        {
            Directory.CreateSymbolicLink(link, @"\\server.invalid\share\wallets");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // this account may not create symbolic links (no Developer Mode, not elevated)
        }

        try
        {
            if (new DirectoryInfo(link).ResolveLinkTarget(returnFinalTarget: true) is null)
            {
                return; // this system does not resolve the link, so there is nothing to judge
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // as above: a link to an unreachable share that the system will not follow
        }

        Assert.True(KeptWalletFiles.IsOnNetworkMount(link));
        Assert.Equal(KeptWalletFiles.NotLocalText, KeptWalletFiles.FolderProblem(link, []));
        using var files = new WalletFiles([1], [2], string.Empty);
        Assert.Throws<NotLocalFolderException>(() => KeptWalletFiles.Write(link, "wallet", files));
    }

    [Fact]
    public void ALocalFolderAndALinkToOneStayLocal()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_dir, "local")).FullName;
        Assert.False(KeptWalletFiles.IsOnNetworkMount(folder));
        Assert.Null(KeptWalletFiles.FolderProblem(folder, []));

        string link = Path.Combine(_dir, "linked");
        try
        {
            Directory.CreateSymbolicLink(link, folder);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // this account may not create symbolic links
        }

        Assert.False(KeptWalletFiles.IsOnNetworkMount(link));
        Assert.Null(KeptWalletFiles.FolderProblem(link, []));
    }
}
