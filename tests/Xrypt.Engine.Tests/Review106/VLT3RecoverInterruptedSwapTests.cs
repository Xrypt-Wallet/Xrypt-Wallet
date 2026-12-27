using Xrypt.Engine.Files;
using Xrypt.Engine.Tests.Review104;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>VLT-3: what <see cref="VaultStore.RecoverInterruptedSwap"/> puts back, and what it leaves alone.</summary>
[Collection(PendingDuressWork.Name)]
public sealed class VLT3RecoverInterruptedSwapTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-vlt3r-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    private string TmpPath => VaultPath + ".tmp";

    public void Dispose()
    {
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A temporary folder left behind is harmless.
        }
    }

    [Fact]
    public void TheNewVaultTakesItsNameAndTheDisplacedOneGoes()
    {
        VLT3InterruptedSwapTests.LeaveTheSwapHalfWay(VaultPath);
        byte[] newer = File.ReadAllBytes(TmpPath);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.Equal(newer, File.ReadAllBytes(VaultPath));
        Assert.False(File.Exists(TmpPath));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    [Fact]
    public void ARestoreCutShortKeepsTheVaultItReplaced()
    {
        PendingDuressWork.CreateVault(VaultPath);
        string kept = VaultPath + ".replaced-20261210-120000";
        File.Copy(VaultPath, kept);
        byte[] older = File.ReadAllBytes(kept);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real)); // the restored one differs
        File.Move(VaultPath, TmpPath);
        byte[] restored = File.ReadAllBytes(TmpPath);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.Equal(restored, File.ReadAllBytes(VaultPath));
        Assert.Equal(older, File.ReadAllBytes(kept));
        Assert.False(File.Exists(TmpPath));
    }

    [Fact]
    public void ATemporaryFileThatIsNoVaultIsNotPutInPlace()
    {
        VLT3InterruptedSwapTests.LeaveTheSwapHalfWay(VaultPath);
        byte[] partial = new byte[4096];
        Random.Shared.NextBytes(partial);
        File.WriteAllBytes(TmpPath, partial);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.False(VaultStore.Exists(VaultPath));
        Assert.Equal(partial, File.ReadAllBytes(TmpPath));
        Assert.True(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
    }

    /// <summary>A vault under the temporary name with no displaced version beside it is not what a cut-short swap
    /// leaves (a destroy or a first setup cut short can leave it), so it is not brought back.</summary>
    [Fact]
    public void AVaultAloneUnderTheTemporaryNameIsNotPutInPlace()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Move(VaultPath, TmpPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.False(VaultStore.Exists(VaultPath));
        Assert.Equal(waiting, File.ReadAllBytes(TmpPath));
    }

    /// <summary>A stop just after the swap leaves the version it displaced, which after a duress wipe holds the wiped profile and
    /// the flag. The start removes it, without waiting for the next unlock.</summary>
    [Fact]
    public void AVersionLeftByAStopAfterTheSwapGoes()
    {
        PendingDuressWork.CreateVault(VaultPath);
        byte[] displaced = File.ReadAllBytes(VaultPath);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        File.WriteAllBytes(AtomicReplace.PreviousPath(VaultPath), displaced);
        byte[] live = File.ReadAllBytes(VaultPath);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.Equal(live, File.ReadAllBytes(VaultPath));
    }

    [Fact]
    public void ADamagedVaultKeepsTheVersionItDisplaced()
    {
        PendingDuressWork.CreateVault(VaultPath);
        byte[] displaced = File.ReadAllBytes(VaultPath);
        File.WriteAllBytes(AtomicReplace.PreviousPath(VaultPath), displaced);
        byte[] damaged = (byte[])displaced.Clone();
        damaged[1000] ^= 1;
        File.WriteAllBytes(VaultPath, damaged);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.Equal(displaced, File.ReadAllBytes(AtomicReplace.PreviousPath(VaultPath))); // it may be the last whole one
    }

    [Fact]
    public void NothingChangesBesideALiveVault()
    {
        VLT3InterruptedSwapTests.LeaveTheSwapHalfWay(VaultPath);
        File.Copy(AtomicReplace.PreviousPath(VaultPath), VaultPath); // a live vault after all
        byte[] live = File.ReadAllBytes(VaultPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        VaultStore.RecoverInterruptedSwap(VaultPath);

        Assert.Equal(live, File.ReadAllBytes(VaultPath));
        Assert.Equal(waiting, File.ReadAllBytes(TmpPath));
    }

    /// <summary>A restore writes the temporary name, so a whole vault that waits there alone is put back first.</summary>
    [Fact]
    public void ARestoreFirstPutsBackAVaultAloneUnderTheTemporaryName()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Move(VaultPath, TmpPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        VaultStore.RecoverBeforeRestore(VaultPath);

        Assert.Equal(waiting, File.ReadAllBytes(VaultPath));
        Assert.False(File.Exists(TmpPath));
    }

    [Fact]
    public void ARestoreStopsWhenTheVaultUnderTheTemporaryNameCannotBeRead()
    {
        PendingDuressWork.CreateVault(VaultPath);
        File.Move(VaultPath, TmpPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        using (new FileStream(TmpPath, FileMode.Open, FileAccess.Read, FileShare.None)) // as another program holds it
        {
            Assert.Throws<IOException>(() => VaultStore.RecoverBeforeRestore(VaultPath));
        }

        Assert.False(VaultStore.Exists(VaultPath));
        Assert.Equal(waiting, File.ReadAllBytes(TmpPath));
    }

    /// <summary>On Windows a file that another program only reads can be read here too, but not moved.</summary>
    [Fact]
    public void ARestoreStopsWhenTheVaultUnderTheTemporaryNameCannotBeMoved()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // an open file can be moved there
        }

        PendingDuressWork.CreateVault(VaultPath);
        File.Move(VaultPath, TmpPath);
        byte[] waiting = File.ReadAllBytes(TmpPath);

        using (new FileStream(TmpPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.Throws<IOException>(() => VaultStore.RecoverBeforeRestore(VaultPath));
        }

        Assert.False(VaultStore.Exists(VaultPath));
        Assert.Equal(waiting, File.ReadAllBytes(TmpPath));
    }

    [Fact]
    public void PartOfAVaultUnderTheTemporaryNameDoesNotStopARestore()
    {
        PendingDuressWork.CreateVault(VaultPath);
        byte[] part = File.ReadAllBytes(VaultPath)[..4096];
        File.Delete(VaultPath);
        File.WriteAllBytes(TmpPath, part);

        VaultStore.RecoverBeforeRestore(VaultPath);

        Assert.False(VaultStore.Exists(VaultPath));
        Assert.Equal(part, File.ReadAllBytes(TmpPath));
    }
}
