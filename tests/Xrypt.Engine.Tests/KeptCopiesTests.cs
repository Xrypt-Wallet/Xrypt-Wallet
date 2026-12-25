using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests;

/// <summary>Covers the dated vault copies that restores keep: only they are listed, deleting them leaves the vault, its
/// recovery copy and every other file as they were, and nothing is deleted while the vault cannot be read.</summary>
public sealed class KeptCopiesTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-kept-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private void CreateVault()
    {
        using PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        VaultStore.Create(VaultPath, pw, new WalletCredentials { Mnemonic = "real seed words" }, argon: new VaultCipher.Argon2Parameters(19_456, 2, 1));
        VaultStore.Load(VaultPath).Unlock(pw); // writes the recovery copy
        Assert.True(File.Exists(VaultStore.RecoveryPath(VaultPath)));
    }

    private string Beside(string suffix, byte[]? bytes = null)
    {
        string path = VaultPath + suffix;
        File.WriteAllBytes(path, bytes ?? File.ReadAllBytes(VaultPath));
        return path;
    }

    [Fact]
    public void OnlyDatedCopiesAreListedAndDeleted()
    {
        CreateVault();
        string[] copies = [Beside(".replaced-20260102-030405"), Beside(".replaced-20260102-030405-2"), VaultStore.UnusedReplacedPath(VaultPath)];
        File.WriteAllBytes(copies[2], File.ReadAllBytes(VaultPath));
        string[] others =
        [
            Beside(".replaced-recovery.tmp"), Beside(".replaced-mine"), Beside(".replaced-20260102-030405.zip"), Beside(".replaced-20260102"),
            Path.Combine(_dir, "other.dat.replaced-20260102-030405"),
        ];
        File.WriteAllBytes(others[^1], [1, 2, 3]);
        Dictionary<string, byte[]> before = Directory.GetFiles(_dir).Except(copies).ToDictionary(f => f, File.ReadAllBytes);

        Assert.Equal(copies.Order(StringComparer.Ordinal), VaultStore.KeptCopies(VaultPath));
        VaultStore.DeleteKeptCopies(VaultPath);

        Assert.Empty(VaultStore.KeptCopies(VaultPath));
        Assert.Equal(before.Keys.Order(StringComparer.Ordinal), Directory.GetFiles(_dir).Order(StringComparer.Ordinal));
        Assert.All(before, file => Assert.Equal(file.Value, File.ReadAllBytes(file.Key)));
    }

    [Fact]
    public void NothingIsDeletedWithoutAWholeVault()
    {
        CreateVault();
        string kept = Beside(".replaced-20260102-030405");
        byte[] damaged = File.ReadAllBytes(VaultPath);
        damaged[20] ^= 1;
        File.WriteAllBytes(VaultPath, damaged);
        Assert.Throws<InvalidDataException>(() => VaultStore.DeleteKeptCopies(VaultPath));
        Assert.True(File.Exists(kept));

        File.Delete(VaultPath);
        Assert.ThrowsAny<IOException>(() => VaultStore.DeleteKeptCopies(VaultPath));
        Assert.True(File.Exists(kept));
    }

    [Fact]
    public void ARestoreFromTheCopySaysSoAndAnOrdinaryUnlockDoesNot()
    {
        CreateVault();
        using PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        using (OpenVault ordinary = VaultStore.Load(VaultPath).OpenSession(pw)!)
        {
            Assert.False(ordinary.IsRestoredFromCopy);
        }

        byte[] damaged = File.ReadAllBytes(VaultPath);
        damaged[20] ^= 1;
        File.WriteAllBytes(VaultPath, damaged);
        using (OpenVault? restored = VaultStore.RecoverSession(VaultPath, pw, new AttemptLimiter(VaultPath + ".attempts.json")).Session)
        {
            Assert.True(restored is { IsRestoredFromCopy: true });
        }

        // The damaged file stays until the user deletes it, through later unlocks too.
        string kept = Assert.Single(VaultStore.KeptCopies(VaultPath));
        using (VaultStore.Load(VaultPath).OpenSession(pw)!)
        {
        }

        Assert.Equal(damaged, File.ReadAllBytes(kept));
    }
}
