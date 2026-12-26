using Xrypt.Engine.Files;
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
    public void ADeletedCopyIsOverwritten()
    {
        CreateVault();
        string kept = Beside(".replaced-20260102-030405");
        byte[] before = File.ReadAllBytes(kept);
        string witness = Path.Combine(_dir, "witness.bin");
        AtomicReplaceTests.HardLink(kept, witness); // shows what happened to the blocks
        using (new LinkCountOverride(1)) // the witness is itself a second name, which would be spared
        {
            VaultStore.DeleteKeptCopies(VaultPath);
        }

        Assert.False(File.Exists(kept));
        byte[] after = File.ReadAllBytes(witness);
        Assert.Equal(before.Length, after.Length);
        Assert.InRange(before.Zip(after).Count(b => b.First == b.Second), 0, before.Length / 64);
    }

    /// <summary>A hard link that the user made of the vault keeps its version, also after a restore gave the vault's file a dated
    /// name: that name and the user's are one file then.</summary>
    [Fact]
    public void ABackupThatSharesItsFileWithACopyStays()
    {
        CreateVault();
        string elsewhere = Directory.CreateDirectory(Path.Combine(_dir, "my backups")).FullName, backup = Path.Combine(elsewhere, "wallets.dat");
        AtomicReplaceTests.HardLink(VaultPath, backup);
        byte[] before = File.ReadAllBytes(backup);
        string kept = VaultPath + ".replaced-20260102-030405", incoming = VaultPath + ".incoming";
        File.Copy(VaultStore.RecoveryPath(VaultPath), incoming);
        File.Move(VaultPath, kept);
        File.Move(incoming, VaultPath); // as a restore from a backup leaves the names

        VaultStore.DeleteKeptCopies(VaultPath);

        Assert.False(File.Exists(kept));
        Assert.Equal(before, File.ReadAllBytes(backup));
        using PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        Assert.True(VaultStore.Load(backup).CheckPassword(pw));
        Assert.True(VaultStore.Load(VaultPath).CheckPassword(pw));
    }

    [Fact]
    public void ACopyThatAnotherProgramHoldsIsReported()
    {
        CreateVault();
        string held = Beside(".replaced-20260102-030405"), free = Beside(".replaced-20260102-030406");
        byte[] before = File.ReadAllBytes(held);
        AtomicReplace.CopyHeldForTesting.Value = copy => copy == held;
        try
        {
            Assert.Contains("Another program holds a copy open", Assert.Throws<IOException>(() => VaultStore.DeleteKeptCopies(VaultPath)).Message, StringComparison.Ordinal);
        }
        finally
        {
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.Equal(before, File.ReadAllBytes(held));
        Assert.False(File.Exists(free));
        VaultStore.DeleteKeptCopies(VaultPath);
        Assert.Empty(VaultStore.KeptCopies(VaultPath));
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

    /// <summary>The first write would put a file in the place of a linked vault file and leave the one on the other drive as it was,
    /// out of reach of later saves and of a wipe. It is refused before any password is tried, so in the same words for each. A
    /// linked data folder works.</summary>
    [Fact]
    public void AVaultFileThatIsALinkIsRefusedAndALinkedFolderOpens()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // a link needs a right there that a test run does not have
        }

        CreateVault();
        string drive = Directory.CreateDirectory(Path.Combine(_dir, "drive")).FullName, real = Path.Combine(drive, "wallets.dat");
        File.Move(VaultPath, real);
        File.CreateSymbolicLink(VaultPath, real);
        byte[] before = File.ReadAllBytes(real);
        string[] names = Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories);

        Assert.Contains("link the whole data folder instead", Assert.Throws<IOException>(() => VaultStore.Load(VaultPath)).Message, StringComparison.Ordinal);
        Assert.Equal(VaultStore.LinkMessage, Assert.Throws<IOException>(() => VaultStore.LoadForPasswordCheck(VaultPath)).Message);
        Assert.False(VaultStore.CanRecover(VaultPath)); // the copy beside it is not offered in its place
        Assert.Equal(real, new FileInfo(VaultPath).LinkTarget);
        Assert.Equal(before, File.ReadAllBytes(real));
        Assert.Equal(names, Directory.GetFileSystemEntries(_dir, "*", SearchOption.AllDirectories));

        // With the drive away it is the same, instead of the offer to set up a vault.
        File.Move(real, real + ".away");
        Assert.True(VaultStore.IsLockedHere(VaultPath));
        Assert.Equal(VaultStore.LinkMessage, Assert.Throws<IOException>(() => VaultStore.LoadForPasswordCheck(VaultPath)).Message);
        File.Move(real + ".away", real);

        string folder = Path.Combine(_dir, "data");
        Directory.CreateSymbolicLink(folder, drive);
        using PinnedSecret pw = PinnedSecret.FromPassword("main-password-123".ToCharArray());
        Assert.NotNull(VaultStore.Load(Path.Combine(folder, "wallets.dat")).Unlock(pw));
        Assert.NotEqual(before, File.ReadAllBytes(real)); // written on the drive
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
