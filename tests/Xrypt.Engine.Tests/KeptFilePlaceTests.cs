using Xrypt.Engine.Money;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Checks when two secure wallets would write to the same files, so that the second is refused.</summary>
public sealed class KeptFilePlaceTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("xrt-place-").FullName;

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void SameFolderAndNameAreOnePlaceHoweverTheyAreWritten()
    {
        string folder = Directory.CreateDirectory(Path.Combine(_root, "usb")).FullName;
        string other = Directory.CreateDirectory(Path.Combine(_root, "disk")).FullName;

        Assert.True(KeptWalletFiles.IsSamePlace(folder, "Savings", folder, "Savings"));
        Assert.True(KeptWalletFiles.IsSamePlace(folder, "Savings", folder + Path.DirectorySeparatorChar, "savings"));
        Assert.True(KeptWalletFiles.IsSamePlace(folder, "Savings", Path.Combine(other, "..", "usb"), "Savings"));
        Assert.True(KeptWalletFiles.IsSamePlace(folder, "Caf\u00e9", folder, "Cafe\u0301"));
        Assert.False(KeptWalletFiles.IsSamePlace(folder, "Savings", folder, "Savings 2"));
        Assert.False(KeptWalletFiles.IsSamePlace(folder, "Savings", other, "Savings"));
    }

    [Fact]
    public void LinkedFolderIsThePlaceItLeadsTo()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // making a link needs a right there that a test does not have
        }

        string folder = Directory.CreateDirectory(Path.Combine(_root, "usb")).FullName;
        string link = Path.Combine(_root, "shortcut");
        Directory.CreateSymbolicLink(link, folder);

        Assert.True(KeptWalletFiles.IsSamePlace(link, "Savings", folder, "Savings"));
        Assert.True(KeptWalletFiles.IsSamePlace(folder, "Savings", link, "Savings"));
    }
}
