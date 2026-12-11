using System.Runtime.InteropServices;
using Xrypt.Engine.Files;
using Xrypt.Engine.Memory;
using Xrypt.Engine.Tests.Review104;
using Xrypt.Engine.Vault;
using Xunit;

namespace Xrypt.Engine.Tests.Review106;

/// <summary>VLT-4: on Linux and macOS, where the folder flush fails, an earlier write keeps the version it displaced under
/// the second name. The write that carries a duress wipe must still overwrite the version it displaces itself, which
/// holds the wiped profile, rather than drop it when the second name is found taken. A hard link taken on the vault just
/// before the duress unlock shows what became of those blocks.</summary>
[Collection(PendingDuressWork.Name)]
public sealed class VLT4WipeOverAStaleDisplacedVersionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("xrt-vlt4-").FullName;

    private string VaultPath => Path.Combine(_dir, "wallets.dat");

    public void Dispose()
    {
        AtomicReplace.FailFolderSyncForTesting.Value = false;
        AtomicReplace.LinkCountForTesting.Value = null;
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

    [DllImport("libc", SetLastError = true)]
    private static extern int link(string existing, string newName);

    /// <summary>Returns whether the real password still opens the bytes at <paramref name="file"/>.</summary>
    private static bool RealPasswordOpens(string file)
    {
        try
        {
            using PinnedSecret pw = PendingDuressWork.Pw(PendingDuressWork.Real);
            using OpenedSlot? opened = VaultImage.Deserialize(File.ReadAllBytes(file)).TryOpen(pw);
            return opened is not null;
        }
        catch (InvalidDataException)
        {
            return false; // noise, not a vault
        }
    }

    [Fact]
    public void DuressWipeOverwritesTheVersionItDisplacesWhenAnEarlierOneStillWaits()
    {
        if (OperatingSystem.IsWindows())
        {
            return; // no folder flush there, so no earlier version waits
        }

        PendingDuressWork.CreateVault(VaultPath);
        AtomicReplace.FailFolderSyncForTesting.Value = true;
        AtomicReplace.LinkCountForTesting.Value = _ => 1; // the witness below is a second name the test itself made

        // An ordinary unlock on a folder whose flush fails keeps the version it displaced under the second name.
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real));
        Assert.True(File.Exists(AtomicReplace.PreviousPath(VaultPath)));

        string witness = Path.Combine(_dir, "witness");
        Assert.Equal(0, link(VaultPath, witness)); // the blocks of the vault right before the duress unlock
        Assert.True(RealPasswordOpens(witness));
        Assert.True(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Duress));
        AtomicReplace.FailFolderSyncForTesting.Value = false;
        AtomicReplace.LinkCountForTesting.Value = null;
        VaultStore.ForgetPendingDuressWorkForTesting(VaultPath);

        Assert.False(PendingDuressWork.Opens(VaultStore.Load(VaultPath), PendingDuressWork.Real)); // the live vault is wiped
        Assert.False(File.Exists(AtomicReplace.PreviousPath(VaultPath)));
        Assert.False(RealPasswordOpens(witness)); // and the version the wipe displaced is overwritten
    }
}
