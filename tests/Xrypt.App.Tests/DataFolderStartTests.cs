using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.App.Tests;

/// <summary>Covers what a start does to the data folder: it finishes a vault swap that was cut short, but not while another
/// copy of the program runs there, since the swap could be one that copy is making.</summary>
public sealed class DataFolderStartTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-start-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void ASecondLaunchLeavesASwapOfTheRunningCopyAlone()
    {
        string vault = Path.Combine(_dir, "wallets.dat");
        using (PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray()))
        {
            VaultStore.Create(vault, pw, new WalletCredentials { Mnemonic = "words" },
                argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
        }

        // The moment of a swap in which the vault has no name.
        File.Copy(vault, vault + ".prev");
        File.Move(vault, vault + ".tmp");

        Assert.True(InstanceLock.TryTake(_dir, out FileStream? running));
        using (running)
        {
            Assert.NotNull(running);
            AppServices.PrepareDataFolder(_dir, vault);
            Assert.False(File.Exists(vault));
            Assert.True(File.Exists(vault + ".tmp"));
        }

        AppServices.PrepareDataFolder(_dir, vault);
        Assert.True(File.Exists(vault));
        Assert.False(File.Exists(vault + ".tmp"));
    }
}
