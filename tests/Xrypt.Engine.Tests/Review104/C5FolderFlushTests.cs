using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review104;

/// <summary>C5: on Linux and macOS, a displaced version is overwritten only after the folder flush that makes the
/// rename durable has succeeded, so a failed flush cannot cost both versions. A duress wipe still removes it, since
/// there it holds the wiped profile.</summary>
[Collection(PendingDuressWork.Name)]
public class C5FolderFlushTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-c5-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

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
    public void FailedFlushKeepsTheDisplacedVersionUntilAFlushSucceeds()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // no folder flush there
        }

        File.WriteAllText(VaultPath, "old version");
        File.WriteAllText(VaultPath + ".tmp", "new version");
        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            AtomicReplace.Replace(VaultPath + ".tmp", VaultPath);
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.Equal("new version", File.ReadAllText(VaultPath));
        Assert.Equal("old version", File.ReadAllText(AtomicReplace.PreviousPath(VaultPath)));

        File.WriteAllText(VaultPath + ".tmp", "newer version");
        AtomicReplace.Replace(VaultPath + ".tmp", VaultPath);

        Assert.Equal("newer version", File.ReadAllText(VaultPath));
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
    }

    /// <summary>What SECURITY.md says of a disk whose folders cannot be flushed: the version before the first such save stays
    /// for as long as that lasts, and the versions after it are not kept.</summary>
    [Fact]
    public void WhileFlushesFailTheFirstDisplacedVersionStays()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.WriteAllText(VaultPath, "first version");
        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            foreach (string version in new[] { "second version", "third version", "fourth version" })
            {
                File.WriteAllText(VaultPath + ".tmp", version);
                AtomicReplace.Replace(VaultPath + ".tmp", VaultPath);
                Assert.Equal(version, File.ReadAllText(VaultPath));
                Assert.Equal("first version", File.ReadAllText(AtomicReplace.PreviousPath(VaultPath)));
            }
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.Equal(2, Directory.GetFiles(_dir).Length);
    }

    /// <summary>A restore puts the vault in place and then replaces the copy it came from. The new name has to be on disk before
    /// that copy is overwritten, or a power cut between the two could cost both.</summary>
    [Theory]
    [InlineData(PendingDuressWork.Real)]
    [InlineData(PendingDuressWork.Duress)]
    public void ARestoredVaultIsOnDiskBeforeItsCopyGoes(string password)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        PendingDuressWork.CreateVault(VaultPath);
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        File.Delete(VaultPath);
        string elsewhere = Directory.CreateDirectory(Path.Combine(_dir, "state")).FullName; // so its flushes are not counted here
        var steps = new List<string>();
        AtomicReplace.FolderSyncedForTesting.Value = (folder, _) => steps.Add(folder == _dir ? "flushed" : "other");
        AtomicReplace.CopyHeldForTesting.Value = _ =>
        {
            steps.Add("copy goes");
            return false;
        };
        try
        {
            using PinnedSecret pw = PendingDuressWork.Pw(password);
            using OpenVault? session = VaultStore.RecoverSession(VaultPath, pw, new AttemptLimiter(Path.Combine(elsewhere, "attempts.json"))).Session;
            Assert.NotNull(session);
        }
        finally
        {
            AtomicReplace.FolderSyncedForTesting.Value = null;
            AtomicReplace.CopyHeldForTesting.Value = null;
        }

        Assert.Equal(["flushed", "copy goes", "flushed"], steps.Where(s => s != "other")); // the last is the unlock's own swap
    }

    [Fact]
    public void DuressPasswordChangeLeavesNoDisplacedVersionAfterAFailedFlush()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        PendingDuressWork.CreateVault(VaultPath);
        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
            using PinnedSecret next = PendingDuressWork.Pw("another-duress-789");
            Assert.True(VaultStore.Load(VaultPath).ChangePassword(duress, next, new AttemptLimiter(VaultPath + ".attempts.json")).IsRight);
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath))); // it held the real profile
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    [Fact]
    public void ExitTimeWipeLeavesNoDisplacedVersionAfterAFailedFlush()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(VaultPath + ".tmp"); // the wipe cannot be written at the unlock
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        Directory.Delete(VaultPath + ".tmp");

        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            VaultStore.FinishPendingDuressWork(VaultPath);
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    [Fact]
    public void SaveThatCarriesAPendingWipeLeavesNoDisplacedVersionAfterAFailedFlush()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        PendingDuressWork.CreateVault(VaultPath);
        Directory.CreateDirectory(VaultPath + ".tmp"); // the wipe cannot be written at the unlock
        using PinnedSecret duress = PendingDuressWork.Pw(PendingDuressWork.Duress);
        using OpenVault session = VaultStore.Load(VaultPath).OpenSession(duress)!;
        Directory.Delete(VaultPath + ".tmp");
        Assert.True(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);

        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            session.Save(); // the decoy's own save writes the pending wipe
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.False(VaultStore.PendingDuressWorkForTesting(VaultPath).Wipe);
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath))); // it held the real profile
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }

    [Fact]
    public void DuressWipeRemovesTheDisplacedVersionEvenWithoutAFlush()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        PendingDuressWork.CreateVault(VaultPath);
        AtomicReplace.FailFolderSyncForTesting.Value = true;
        try
        {
            Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        }
        finally
        {
            AtomicReplace.FailFolderSyncForTesting.Value = false;
        }

        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath))); // it held the wiped profile
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);
        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
    }
}
